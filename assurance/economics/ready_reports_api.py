"""What changed since last time, and the ready-made reports: three reads (spec section 50).

- ``GET deployments/<uuid>/economics/scenarios/<uuid>/changes/``: two runs of one scenario compared
  (:mod:`.what_changed`); ``newer`` and ``older`` name runs, or ``since`` a day; ``by=change`` gives
  every change its own share.
- ``GET deployments/<uuid>/economics/reports/board/``: the board's page, with that comparison in it.
- ``GET deployments/<uuid>/economics/reports/<name>/``: ``eu-ict-costs`` (``year``, or ``from`` and
  ``to``), ``us-materiality`` (``incident``) and ``insurer`` (:mod:`.ready_reports`).

``output=json`` (where none is named) or ``output=html``, a page to print.

A deployment the caller cannot see, or a scenario of another one, is 404. The first two draw, so
each takes one of the host's economics run slots (:mod:`.capacity`) and answers under one deadline;
who may not start a run is refused the first (403) and gets the board's page without the
comparison, which says so. All three record nothing. Guarded: a fault here leaves these routes
unserved and nothing else. None is a stop, and no stop waits for one.
"""

from __future__ import annotations

import uuid as _uuid
from datetime import date

from django.http import Http404, HttpResponse
from django.urls import path
from django.utils import timezone
from rest_framework import permissions
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from . import capacity, ready_reports, report
from .api import _deployment, _may_write, _table_unavailable
from .engine import currency as _currency
from .engine import parameter_set as pset
from .remediation_api import _engine_unavailable, _refused
from .report_api import (
    NO_STORE,
    REQUEST_BUDGET_SECONDS,
    _scenario,
    _strict_query,
)

OUTPUTS = ("json", "html")


def _day(query: dict[str, str], key: str) -> date | None:
    if key not in query:
        return None
    try:
        day = date.fromisoformat(query[key])
        if day.isoformat() == query[key] and 2000 <= day.year <= 9000:
            return day
    except ValueError:
        pass
    raise _refused(
        "field_malformed", f"{key} is a date, YYYY-MM-DD, from the year 2000 on"
    )


def _id(query: dict[str, str], key: str) -> _uuid.UUID | None:
    try:
        return _uuid.UUID(query[key]) if key in query else None
    except ValueError:
        raise _refused("field_malformed", f"{key} is a uuid") from None


class _PageView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def perform_content_negotiation(self, request, force=False):
        return super().perform_content_negotiation(request, force=True)

    def _query(self, request, *allowed: str) -> dict[str, str]:
        query = _strict_query(request, ("output", *allowed))
        if query.get("output", "json") not in OUTPUTS:
            raise _refused("field_malformed", f"output is one of {list(OUTPUTS)}")
        return query

    def _answer(self, query, make, page) -> HttpResponse:
        """``make``'s document as JSON or as a page, or why there is none."""
        from . import simulation_service

        try:
            _currency.require_pinned()
            document = make()
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except (pset.ProbabilisticEngineUnavailable, ImportError):
            return _engine_unavailable()
        except MemoryError:
            return Response(
                {
                    "code": "memory_exhausted",
                    "detail": "the question could not hold its values",
                },
                status=503,
            )
        except ValueError as refused:
            # Every refusal is a ValueError with a code; anything else is a fault and raised.
            code = getattr(refused, "code", None)
            if code is None:
                raise
            if code in simulation_service.UNRECORDED:
                return Response({"code": code, "detail": refused.detail}, status=503)
            raise _refused(code, refused.detail or str(refused)) from None
        if query.get("output", "json") == "json":
            response = HttpResponse(
                report.canonical_bytes(document), content_type="application/json"
            )
        else:
            response = HttpResponse(
                page(document), content_type="text/html; charset=utf-8"
            )
            response["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'"
            )
        response["X-Content-Type-Options"] = "nosniff"
        response["Cache-Control"] = NO_STORE
        return response


class ScenarioChangesView(_PageView):
    @capacity.capped
    def get(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        if not _may_write(request.user):
            raise PermissionDenied(
                "Comparing two runs draws simulated years: it requires an admin or analyst role."
            )
        found = _scenario(deployment, scenario)
        query = self._query(request, "newer", "older", "since", "by")
        newer, older, since = (
            _id(query, "newer"),
            _id(query, "older"),
            _day(query, "since"),
        )
        if older is not None and since is not None:
            raise _refused(
                "field_malformed", "older names a run and since a day: one of the two"
            )
        from . import ready_pages, what_changed

        by = query.get("by", what_changed.BY_CAUSE)
        if by not in (what_changed.BY_CAUSE, what_changed.BY_CHANGE):
            raise _refused("field_malformed", "by is cause or change")
        return self._answer(
            query,
            lambda: what_changed.compared(
                *what_changed.pair(found, newer=newer, older=older, since=since),
                by=by,
                time_budget=REQUEST_BUDGET_SECONDS,
            ),
            ready_pages.changed_page,
        )


class BoardReportView(_PageView):
    @capacity.capped
    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        query = self._query(request)
        from . import ready_pages, simulation_service, what_changed

        def changed(version, built):
            if not _may_write(request.user):
                return (
                    None,
                    "comparing two runs draws simulated years, which an admin or an analyst may start",
                )
            try:
                return what_changed.compared(
                    *what_changed.pair(version, newer=built["simulation"]["uuid"]),
                    time_budget=REQUEST_BUDGET_SECONDS,
                ), None
            except ValueError as refused:
                if getattr(refused, "code", None) in {
                    None,
                    *simulation_service.UNRECORDED,
                }:
                    raise
                return None, refused.detail or str(refused)

        return self._answer(
            query,
            lambda: ready_reports.board(deployment, timezone.now().date(), changed),
            ready_pages.report_page,
        )


class ReadyReportView(_PageView):
    def get(self, request, uuid, name):
        deployment = _deployment(request, uuid)
        if name not in ready_reports.NAMES:
            raise Http404
        from . import ready_pages

        today = timezone.now().date()
        if name == ready_reports.EU:
            query = self._query(request, "year", "from", "to")
            first, last = self._year(query, today)

            def make():
                return ready_reports.eu_costs(deployment, today, first=first, last=last)
        elif name == ready_reports.US:
            query = self._query(request, "incident")
            incident = _id(query, "incident")

            def make():
                return ready_reports.us_materiality(
                    deployment, today, incident=incident
                )
        else:
            query = self._query(request)

            def make():
                return ready_reports.insurer(deployment, today)

        return self._answer(query, make, ready_pages.report_page)

    def _year(self, query, today: date) -> tuple[date, date]:
        """The reference year: a calendar year (the last completed one where none is named), or an
        accounting year by its two ends."""
        first, last = _day(query, "from"), _day(query, "to")
        if first is None and last is None:
            year = query.get("year", str(today.year - 1))
            if (
                len(year) != 4
                or not (year.isascii() and year.isdigit())
                or not 2000 <= int(year) <= today.year
            ):
                raise _refused(
                    "field_malformed", "year is a year from 2000 to this one"
                )
            return date(int(year), 1, 1), date(int(year), 12, 31)
        if (
            first is None
            or last is None
            or "year" in query
            or not 0 < (last - first).days <= 371
            or first > today
        ):
            raise _refused(
                "field_malformed",
                "an accounting year is from and to, at most 53 weeks, and has begun; without year",
            )
        return first, last


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/changes/",
        ScenarioChangesView.as_view(),
        name="deployment-economics-scenario-changes",
    ),
    path(
        "deployments/<uuid:uuid>/economics/reports/board/",
        BoardReportView.as_view(),
        name="deployment-economics-report-board",
    ),
    path(
        "deployments/<uuid:uuid>/economics/reports/<slug:name>/",
        ReadyReportView.as_view(),
        name="deployment-economics-report-ready",
    ),
]
