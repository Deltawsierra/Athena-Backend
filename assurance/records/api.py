"""The routes of :mod:`assurance.records`, mounted under ``/api/assurance/`` by
:mod:`assurance.urls` behind a guard of their own: a fault here leaves these routes
unserved and nothing else.

- ``GET  deployments/<uuid>/fixed-lists/``: the deployment's lists, every version, the
  newest first, each with its reading; and the template of each kind that has one.
  ``?purpose=``, ``?key=`` and ``?offset=`` narrow it.
- ``POST deployments/<uuid>/fixed-lists/``: fix the next version of a list (201).
- ``GET  deployments/<uuid>/fixed-lists/<list uuid>/answers/``: one version's reading, and
  every answer recorded to it, the newest first.
- ``POST deployments/<uuid>/fixed-lists/<list uuid>/answers/``: record an answer (201).

- ``GET  deployments/<uuid>/measured-runs/``: what the deployment's runs measured, the
  newest first, each with its document and what it rests on. ``?family=`` narrows it.
- ``POST deployments/<uuid>/measured-runs/``: record a run, signed or reported (201).

- ``GET  deployments/<uuid>/outside-reports/``: the reports of tools the customer already
  uses, the newest first, each with how many of its lines our own tests confirmed, did not
  confirm, and never examined.
- ``POST deployments/<uuid>/outside-reports/``: record one, or a trace an agent's own tracing
  wrote (201): a form with its ``format`` and its ``file``, of at most
  :data:`~assurance.records.outside_formats.MAX_BYTES`, and ``texts=keep`` where what people
  wrote in a trace is to be kept.
- ``GET  deployments/<uuid>/outside-reports/<report uuid>/``: its lines. ``?standing=``,
  ``?claim=`` and ``?offset=`` narrow them.
- ``POST deployments/<uuid>/outside-reports/<report uuid>/``: name the test of ours that has
  something to say of one line (201).

A deployment the caller cannot see is 404 whether or not it exists, and so is a list of
another deployment. Every role reads; only an admin writes. A body is strict JSON of at
most :data:`MAX_BODY_BYTES`. Every refusal has a code and says that nothing was recorded,
and every answer carries ``Cache-Control: no-store``. No route here is a stop, and none is
on a stop's path (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

import re

from django.http import QueryDict
from django.shortcuts import get_object_or_404
from django.urls import path
from mythos_core import strict
from rest_framework import permissions, status
from rest_framework.exceptions import PermissionDenied, UnsupportedMediaType, ValidationError
from rest_framework.parsers import BaseParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.models import Deployment
from assurance.views import _is_admin, _is_privileged

from . import fixed_lists as fl
from . import gate, lists, outside_reports, runs
from . import outside_formats as of
from .models import FixedList, OutsideReport
from .refusals import RecordRefused

#: The largest body a list or an answer is posted in: what the gateway inspects whole.
MAX_BODY_BYTES = 64 * 1024
PAGE_SIZE = 20
LINES_PAGE_SIZE = 50
#: What a form around a report may add to it: its boundaries, its part headers, its format.
FORM_BYTES = 16 * 1024
MAX_OFFSET = 100_000

_DIGITS = re.compile(r"[0-9]{1,6}")


class RawBodyParser(BaseParser):
    """The body's bytes as they came, one past the bound at most, for the core's strict
    reader: it refuses a key given twice and a number that is none, which a JSON parser
    lets through."""

    media_type = "application/json"

    def parse(self, stream, media_type=None, parser_context=None):
        return stream.read(MAX_BODY_BYTES + 1)


def _too_large() -> RecordRefused:
    return RecordRefused("body_too_large", f"a body is at most {MAX_BODY_BYTES} bytes")


class RecordsView(APIView):
    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [RawBodyParser]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def handle_exception(self, exc):
        if isinstance(exc, RecordRefused):
            return Response({"code": exc.code, "detail": exc.reason, "recorded": False}, status=exc.status)
        return super().handle_exception(exc)

    def deployment(self, uuid) -> Deployment:
        """The deployment asked for, as the deployment list scopes them: every one for an
        admin or an analyst, their own for anyone else."""
        deployments = Deployment.objects.all()
        if not _is_privileged(self.request.user):
            deployments = deployments.filter(owner=self.request.user)
        return get_object_or_404(deployments, uuid=uuid)

    def writer(self):
        if not _is_admin(self.request.user):
            raise PermissionDenied("Changing the assurance record requires an admin role.")
        return self.request.user

    def declared(self) -> int:
        try:
            return int(self.request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            return 0

    def body(self) -> object:
        if self.declared() > MAX_BODY_BYTES:
            raise _too_large()
        raw = self.request.data or b""  # no body at all is handed over as nothing, and refused as not JSON
        if isinstance(raw, QueryDict):
            raise UnsupportedMediaType(self.request.content_type)
        if len(raw) > MAX_BODY_BYTES:
            raise _too_large()
        try:
            return strict.loads(raw)
        except strict.StrictRefused as exc:
            raise RecordRefused("malformed", f"the body is not strict JSON ({exc.code})") from None

    def offset(self) -> int:
        raw = self.request.query_params.get("offset", "0")
        offset = int(raw) if _DIGITS.fullmatch(raw) else -1
        if not 0 <= offset <= MAX_OFFSET:
            raise ValidationError({"offset": f"must be a non-negative integer no greater than {MAX_OFFSET}."})
        return offset


class FixedListsView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        purpose, key = request.query_params.get("purpose"), request.query_params.get("key")
        if purpose is not None and purpose not in fl.PURPOSES:
            raise ValidationError({"purpose": f"must be one of {', '.join(fl.PURPOSES)}."})
        if key is not None and fl.NAME.fullmatch(key) is None:
            raise ValidationError({"key": "must be 1 to 64 of a-z, 0-9, dot, dash and underscore."})
        return Response(lists.page(deployment, purpose=purpose, key=key, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = lists.fix(deployment, self.body(), by=by)
        reading = lists.readings(deployment, [row])[row.pk]
        return Response(
            {"recorded": True, "list": lists.served(row, reading, row.version)}, status=status.HTTP_201_CREATED
        )


class ListAnswersView(RecordsView):
    def _list(self, deployment, fixed_list) -> FixedList:
        return get_object_or_404(FixedList.objects.filter(deployment_id=deployment.pk), uuid=fixed_list)

    def get(self, request, uuid, fixed_list):
        deployment = self.deployment(uuid)
        row = self._list(deployment, fixed_list)
        return Response(lists.answers_page(deployment, row, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid, fixed_list):
        deployment, by = self.deployment(uuid), self.writer()
        row = self._list(deployment, fixed_list)
        record = gate.agree if row.purpose == fl.ACCEPTANCE_CRITERIA else lists.answer
        recorded = record(deployment, row, self.body(), by=by)
        return Response(
            {
                "recorded": True, "answer": str(recorded.uuid),
                "list": lists.served(row, lists.readings(deployment, [row])[row.pk], row.version),
            },
            status=status.HTTP_201_CREATED,
        )


class MeasuredRunsView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        family = request.query_params.get("family")
        if family is not None and fl.NAME.fullmatch(family) is None:
            raise ValidationError({"family": "must be 1 to 64 of a-z, 0-9, dot, dash and underscore."})
        return Response(runs.page(deployment, family=family, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = runs.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "measured_run": runs.serve(deployment, [row])[0]}, status=status.HTTP_201_CREATED)


class OutsideReportsView(RecordsView):
    #: A file part is never copied to the gateway (``audit.middleware``), and is on disk, not
    #: in memory, above Django's own limit.
    parser_classes = [MultiPartParser]

    def get(self, request, uuid):
        return Response(outside_reports.page(self.deployment(uuid), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        # Before the form is parsed, and again as it is read: the first is what was said.
        if self.declared() > of.MAX_BYTES + FORM_BYTES:
            raise RecordRefused("report_too_large", of.REFUSALS["report_too_large"])
        posted, form = request.FILES.getlist("file"), request.data.getlist("format")
        texts = request.data.getlist("texts")
        if len(posted) != 1 or len(form) != 1 or set(request.data) - {"texts"} != {"file", "format"}:
            raise RecordRefused("malformed", "a report is posted as a form with one file and its format, and nothing else")
        if texts not in ([], ["keep"]):
            raise RecordRefused("malformed", "texts is keep, or is not sent: what people wrote in a trace is then left out")
        row = outside_reports.record(deployment, posted[0].read(of.MAX_BYTES + 1), form[0], by=by, texts=bool(texts))
        return Response(
            {"recorded": True, "outside_report": outside_reports.head(deployment, row)}, status=status.HTTP_201_CREATED)


class OutsideReportView(RecordsView):
    def _report(self, deployment, report, rows=OutsideReport.objects) -> OutsideReport:
        return get_object_or_404(rows.filter(deployment_id=deployment.pk).select_related("deployment"), uuid=report)

    def _one_of(self, name: str, allowed: tuple[str, ...]) -> str | None:
        asked = self.request.query_params.get(name)
        if asked is not None and asked not in allowed:
            raise ValidationError({name: f"must be one of {', '.join(allowed)}."})
        return asked

    def get(self, request, uuid, report):
        deployment = self.deployment(uuid)
        return Response(outside_reports.lines_page(
            deployment, self._report(deployment, report), offset=self.offset(), page_size=LINES_PAGE_SIZE,
            standing=self._one_of("standing", outside_reports.STANDINGS), claim=self._one_of("claim", of.CLAIMS)))

    def post(self, request, uuid, report):
        deployment, by = self.deployment(uuid), self.writer()
        row = self._report(deployment, report, OutsideReport.objects.defer("lines"))
        examination = outside_reports.examine(deployment, row, self.body(), by=by)
        return Response(
            {"recorded": True, "examination": str(examination.uuid), "outside_report": outside_reports.head(deployment, row)},
            status=status.HTTP_201_CREATED)


urlpatterns = [
    path("deployments/<uuid:uuid>/fixed-lists/", FixedListsView.as_view(), name="deployment-fixed-lists"),
    path(
        "deployments/<uuid:uuid>/fixed-lists/<uuid:fixed_list>/answers/",
        ListAnswersView.as_view(),
        name="deployment-fixed-list-answers",
    ),
    path("deployments/<uuid:uuid>/measured-runs/", MeasuredRunsView.as_view(), name="deployment-measured-runs"),
    path("deployments/<uuid:uuid>/outside-reports/", OutsideReportsView.as_view(), name="deployment-outside-reports"),
    path(
        "deployments/<uuid:uuid>/outside-reports/<uuid:report>/",
        OutsideReportView.as_view(),
        name="deployment-outside-report",
    ),
]
