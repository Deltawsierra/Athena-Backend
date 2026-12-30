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

- ``GET  deployments/<uuid>/people-counts/``: how many people the deployment's incidents
  affect, every version, the newest first. ``?finding=`` narrows it to one incident.
- ``POST deployments/<uuid>/people-counts/``: record the next count of an incident (201).

- ``GET  deployments/<uuid>/outcome-measures/``: time to find, time to answer and wrong
  alarms, for the findings first recorded in one window: ``?from=`` and ``?to=``, two days,
  the first in it and the last not; the last 90 days where neither is named.
- ``GET  deployments/<uuid>/defense-numbers/``: how well the defenses worked, figure by figure, over
  the same window, each with its count, its base, its range, what it does not prove, or why it is
  not measured here and which system could.
- ``GET  deployments/<uuid>/finding-beginnings/``: what people stated of when a finding's
  weakness began and who found it first, the newest first.
- ``POST deployments/<uuid>/finding-beginnings/``: state one (201).
- ``GET  deployments/<uuid>/paired-runs/``: lists of cases run on two versions, the newest
  first, each with what it shows.
- ``POST deployments/<uuid>/paired-runs/``: record one (201).

- ``GET  deployments/<uuid>/supplier-sheets/``: what each supplier holds of the customer's
  data, every version, the newest first. ``?key=`` narrows it to one supplier.
- ``POST deployments/<uuid>/supplier-sheets/``: record the next version of a sheet (201).
- ``GET  deployments/<uuid>/supplier-sheets/<sheet uuid>/text/``: one version as a page of
  plain text.
- ``GET  deployments/<uuid>/supplier-fields/``: which supplier holds which field, over the
  sheets in force.

- ``GET  deployments/<uuid>/collected-records/``: what collectors saw, the last recorded
  first, each with whether its signature verifies now. ``?belongs_to=`` and ``?subject=``
  narrow it.
- ``POST deployments/<uuid>/collected-records/``: record one signed sighting (201).
- ``GET  deployments/<uuid>/remediation-receipts/<list uuid>/``: which copies of a
  ``running_copies`` list an update reached.

- ``GET  deployments/<uuid>/copy-tables/``: the tables of copies, the last recorded first, each
  with its counts, and coverage by copy as the newest one makes it.
- ``POST deployments/<uuid>/copy-tables/``: record one, as the tool wrote it (201).
- ``GET  deployments/<uuid>/copy-tables/<table uuid>/``: one table, whole.

- ``GET  deployments/<uuid>/failure-cards/``: the cards of the deployment's failures, every
  revision, the newest first, and the count of open failures with and without one.
  ``?subject=`` narrows it to one failure's.
- ``POST deployments/<uuid>/failure-cards/``: record the next revision of a card (201).

- ``GET  deployments/<uuid>/devices/``: each device with its four answers, by key, from the
  version of its sheet in force. ``?key=`` narrows it to one.
- ``POST deployments/<uuid>/devices/``: record the next version of a device's sheet (201).
- ``GET  deployments/<uuid>/devices/<key>/reports/``: what was handed in of one device, the
  latest read first.
- ``POST deployments/<uuid>/devices/<key>/reports/``: hand in a reading, or a test of its
  alarm (201).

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

- ``GET  deployments/<uuid>/repair-plans/``: the plans of the deployment's repairs, every
  version, the newest first, each with whether the repair may be called done and what is
  missing. ``?finding=`` narrows it to one finding's.
- ``POST deployments/<uuid>/repair-plans/``: record the next version of a plan (201).
- ``GET  deployments/<uuid>/repair-plans/<plan uuid>/text/``: one version as a page of plain
  text.
- ``POST deployments/<uuid>/repair-plans/<plan uuid>/acts/``: say yes to a version, that a
  thing it needs before is so, or that an access was taken back (201).
- ``GET  deployments/<uuid>/repair-tries/``: what a runner sent after each repair, the newest
  first, a test that was not run reading "not tried". ``?finding=`` narrows it.
- ``GET  deployments/<uuid>/stage-coverage/``: for each running copy, whether its network,
  host, identity and application were looked at, and how.

- ``GET  deployments/<uuid>/recoveries/``: each incident's way back to service: its eight
  gates, whether service is back, whether remote control is trusted, the runbook in its order
  and whether the recovery is closed. ``?finding=`` reads one incident, also one of which
  nothing is recorded yet.
- ``POST deployments/<uuid>/recoveries/``: record a person's word on one part of one (201).
- ``POST deployments/<uuid>/recoveries/<finding uuid>/acts/``: accept a gate that is not open,
  or say that a step of the runbook was done (201).
- ``GET  deployments/<uuid>/recoveries/<finding uuid>/text/``: one incident as a page of plain
  text.

- ``GET  deployments/<uuid>/result-parts/``: the parts results rest on and the version of each
  in use, how the newest result of each test stands, and every retest that is owed.
- ``POST deployments/<uuid>/result-parts/``: record which version of a part is in use (201).
- ``POST deployments/<uuid>/result-parts/footings/``: record which parts a result rests on (201).
- ``POST deployments/<uuid>/result-parts/owners/``: name who does a retest, and by when (201).

- ``GET  deployments/<uuid>/own-incidents/``: the incidents in our own products as they serve
  this deployment, each with its eight stages, what was expected to report and which jobs waited.
- ``POST deployments/<uuid>/own-incidents/``: record a person's word on one part of one (201).
- ``GET  deployments/<uuid>/own-incidents/<incident uuid>/text/``: one as a page of plain text.

- ``GET  deployments/<uuid>/attributions/``: who was behind an incident, in five steps, each as it
  reads now. ``?finding=`` or ``?own_incident=`` reads one incident.
- ``POST deployments/<uuid>/attributions/``: record a person's word on one step (201).
- ``POST deployments/<uuid>/attributions/yes/``: record a named person's yes to naming a person, or
  to handing one package over (201).
- ``GET  deployments/<uuid>/handoffs/``: the packages for police or an insurer: what is in each,
  what was left out and why, and whether it may be handed over.
- ``POST deployments/<uuid>/handoffs/``: put one together (201).
- ``GET  deployments/<uuid>/handoffs/<package uuid>/text/``: read one out, to an admin, while its
  yes is in force.

- ``GET  deployments/<uuid>/connections/``: the routes into the deployment and its suppliers' ways
  in, which were looked at, and what nobody can list.
- ``POST deployments/<uuid>/connections/``: record the next version of one of the two lists (201).
- ``POST deployments/<uuid>/connections/looks/``: record a look at one connection (201).

- ``GET  deployments/<uuid>/incident-records/``: incidents already on record, each in three
  judgments, with four verdicts on each action in it and how long each step of the response took.
  ``?finding=`` or ``?own_incident=`` reads one incident, also one of which none of this is said.
- ``POST deployments/<uuid>/incident-records/``: record the next version of one part of one (201).
- ``GET  deployments/<uuid>/incident-records/text/``: the one asked for as a page of plain text.

- ``GET  deployments/<uuid>/dependents/``: the keys and the names in the DNS, each with what still
  uses it and how far a change has come. ``?kind=`` narrows it to ``key`` or ``dns_name``.
- ``POST deployments/<uuid>/dependents/``: record a person's word on one part of one (201).
- ``GET  deployments/<uuid>/dependents/<subject uuid>/text/``: one as a page of plain text.

- ``GET  deployments/<uuid>/incident-keys/``: the keys that were in an incident, each with who issued
  it, what our side did with it and whether its issuer still takes it, those still accepted first.
  ``?finding=`` or ``?own_incident=`` narrows it to one. They are recorded through ``dependents/``.

- ``GET  deployments/<uuid>/money-ways/``: the ways software can send money, and whether anybody outside
  that software approves; on top the ones that pay the most and that nobody outside approves.
- ``POST deployments/<uuid>/money-ways/``: record the next version of one, or that it is gone (201).

- ``GET  deployments/<uuid>/repair-objects/``: the exact objects a repair is of, in one record with
  the decision, the yes, the state before and after, and the retest. ``?finding=`` reads one.
- ``POST deployments/<uuid>/repair-objects/``: record the next version of the objects of one (201).

- ``GET  deployments/<uuid>/outages/``: how much work a customer got done while a system of theirs
  was out, from their own order records.
- ``POST deployments/<uuid>/outages/``: record the next version of one (201).
- ``GET  deployments/<uuid>/outages/<outage uuid>/orders/``: the counted hours handed in for one.
- ``POST deployments/<uuid>/outages/<outage uuid>/orders/``: hand them in (201), as a list, or as a
  form with ``said`` and a CSV ``file`` of at most :data:`~assurance.records.outage_orders.MAX_FILE_BYTES`.

- ``GET  deployments/<uuid>/trace-stores/``: who can read what the AI was asked and answered: each store
  that keeps it, with every question answered, and the same questions over all of them.
- ``POST deployments/<uuid>/trace-stores/``: hand in who can get into one store, its next version (201),
  as JSON with ``rows``, or as a form with ``said`` and a CSV ``file`` of at most
  :data:`~assurance.records.trace_access.MAX_FILE_BYTES`.
- ``GET  deployments/<uuid>/trace-stores/<name>/``: the rows handed in for one. ``?question=``,
  ``?version=`` and ``?offset=`` narrow them.

- ``GET  deployments/<uuid>/workflow-packages/``: the packages on one workflow each, made for somebody
  outside, the newest first, and what one can name. ``?key=`` narrows it to one workflow.
- ``POST deployments/<uuid>/workflow-packages/``: make one (201), at most
  :data:`~assurance.records.workflow_packages.MOST_A_MINUTE` in a minute (429).
- ``GET  deployments/<uuid>/workflow-packages/<package uuid>/``: one as it was made, every decision on
  it, and what changed since.
- ``GET  deployments/<uuid>/workflow-packages/<package uuid>/file/``: the file to check, as JSON.
- ``GET  deployments/<uuid>/workflow-packages/<package uuid>/page/``: the page to read and print, as HTML.
- ``POST deployments/<uuid>/workflow-packages/<package uuid>/decisions/``: record what the customer
  decided on exactly that package (201).

- ``GET  deployments/<uuid>/agreement/``: which agreement the system is tested under now, its fixed
  words, whether the gate's mode fits it, and every version, the newest first.
- ``POST deployments/<uuid>/agreement/``: record its next version (201).
- ``GET  deployments/<uuid>/crossovers/``: the same cases run once while the gate only watched and once
  while it held back, the last recorded first, each with what its pairs show.
- ``POST deployments/<uuid>/crossovers/``: record one (201).
- ``GET  deployments/<uuid>/crossovers/<run uuid>/``: one, case by case.
- ``GET  agreements/``: the systems with no agreement in force, and those whose gate and agreement
  differ. For an administrator, since it is over every customer.

A deployment the caller cannot see is 404 whether or not it exists, and so is a list of
another deployment. Every role reads; only an admin writes. A body is strict JSON of at
most :data:`MAX_BODY_BYTES`. A write that met a busy database is held (``safety.degraded``,
through the URL configuration's own handler): no route here answers for it. Every refusal has
a code and says that nothing was recorded, and every answer carries ``Cache-Control: no-store``. No route here is a stop, and none is
on a stop's path (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime, time

from django.db import transaction
from django.http import Http404, HttpResponse, QueryDict
from django.shortcuts import get_object_or_404
from django.urls import path
from django.utils import timezone
from mythos_core import strict
from rest_framework import permissions, status
from rest_framework.exceptions import PermissionDenied, UnsupportedMediaType, ValidationError
from rest_framework.parsers import BaseParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.inert_export import disposition
from assurance.models import Deployment, Finding
from assurance.views import _is_admin, _is_privileged

from . import fixed_lists as fl
from . import (
    agreement_page, agreements, attribution, collected, connections, copy_tables, crossovers, defense_numbers, dependents, destinations, equipment, failure_cards, gate, handoffs, incident_keys, incident_records,
    lists, money_ways, outage_orders, outages, outcomes, outside_reports, own_incidents, people, receipts, recoveries, recovery_reads, repair_objects,
    repair_plans, repair_tries, result_parts, runs, sheets, stages, trace_access, trace_stores, workflow_packages,
)
from . import outside_formats as of
from . import package_page as printed
from .models import (
    CopyTable, CrossoverRun, DependentsEntry, FixedList, HandoffPackage, OutsideReport, OwnIncidentEntry, RepairPlan, SupplierSheet, WorkflowPackage,
)
from .refusals import RecordRefused

#: The largest body a list or an answer is posted in: what the gateway inspects whole.
MAX_BODY_BYTES = 64 * 1024
PAGE_SIZE = 20
LINES_PAGE_SIZE = 50
#: What a form around a report may add to it: its boundaries, its part headers, its format.
FORM_BYTES = 16 * 1024
MAX_OFFSET = 100_000

_DIGITS = re.compile(r"[0-9]{1,6}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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

    def of_finding(self) -> str | None:
        """The finding ``?finding=`` names, or None where none is asked for."""
        asked = self.request.query_params.get("finding")
        if asked is not None and _UUID.fullmatch(asked) is None:
            raise ValidationError({"finding": "must be a finding's uuid."})
        return asked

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

    def said_and_file(self, request, most: int, what: str) -> tuple[object, bytes | None]:
        """What is said and the file it is said of, from a form with both, or a JSON body and no file."""
        if not request.content_type.startswith("multipart/form-data"):
            return self.body(), None
        if self.declared() > most + FORM_BYTES:
            raise RecordRefused("report_too_large", f"a file is at most {most} bytes")
        posted, said = request.FILES.getlist("file"), request.data.getlist("said")
        if len(posted) != 1 or len(said) != 1 or set(request.data) != {"file", "said"} or not isinstance(said[0], str):
            raise RecordRefused("malformed", f"{what} posted as a form with one file and what is said of it, and nothing else")
        try:
            return strict.loads(said[0]), posted[0].read(most + 1)
        except strict.StrictRefused as exc:
            raise RecordRefused("malformed", f"what is said of the file is not strict JSON ({exc.code})") from None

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


class PeopleCountsView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        finding = request.query_params.get("finding")
        if finding is not None and _UUID.fullmatch(finding) is None:
            raise ValidationError({"finding": "must be a finding's uuid."})
        return Response(people.page(deployment, finding=finding, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row, before = people.record(deployment, self.body(), by=by, now=timezone.now())
        return Response(
            {"recorded": True, "people_count": people.served(row, before, deployment, in_force=row.version)},
            status=status.HTTP_201_CREATED,
        )


def _day(request, name: str) -> datetime | None:
    """The start of the day ``name`` asks for, in UTC, or None where it is not asked for."""
    asked = request.query_params.get(name)
    if asked is None:
        return None
    try:
        day = date.fromisoformat(asked) if _DAY.fullmatch(asked) else None
    except ValueError:
        day = None
    if day is None:
        raise ValidationError({name: "must be a day, YYYY-MM-DD."})
    return datetime.combine(day, time.min, tzinfo=UTC)


class OutcomeMeasuresView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(outcomes.reading(deployment, opened=_day(request, "from"), closed=_day(request, "to")))


class DefenseNumbersView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(defense_numbers.reading(deployment, opened=_day(request, "from"), closed=_day(request, "to")))


class FindingBeginningsView(RecordsView):
    def get(self, request, uuid):
        return Response(outcomes.beginnings_page(self.deployment(uuid), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = outcomes.state_beginning(deployment, self.body(), by=by)
        return Response({"recorded": True, "beginning": outcomes.served_beginning(row)}, status=status.HTTP_201_CREATED)


class PairedRunsView(RecordsView):
    def get(self, request, uuid):
        return Response(outcomes.pairs_page(self.deployment(uuid), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = outcomes.record_pairs(deployment, self.body(), by=by)
        return Response({"recorded": True, "paired_run": outcomes.served_pairs(row)}, status=status.HTTP_201_CREATED)


class SupplierSheetsView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        key = request.query_params.get("key")
        if key is not None and fl.NAME.fullmatch(key) is None:
            raise ValidationError({"key": "must be 1 to 64 of a-z, 0-9, dot, dash and underscore."})
        return Response(sheets.page(deployment, key=key, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = sheets.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "supplier_sheet": sheets.served(row, deployment, {row.pk})}, status=status.HTTP_201_CREATED)


class SupplierSheetTextView(RecordsView):
    def get(self, request, uuid, sheet):
        deployment = self.deployment(uuid)
        row = get_object_or_404(SupplierSheet.objects.filter(deployment_id=deployment.pk), uuid=sheet)
        answer = HttpResponse(sheets.text(row, deployment), content_type="text/plain; charset=utf-8")
        answer["X-Content-Type-Options"] = "nosniff"
        return answer


class SupplierFieldsView(RecordsView):
    def get(self, request, uuid):
        return Response(sheets.fields(self.deployment(uuid)))


class CollectedRecordsView(RecordsView):
    def _named(self, name: str) -> str | None:
        value = self.request.query_params.get(name)
        if value is not None and fl.NAME.fullmatch(value) is None:
            raise ValidationError({name: "must be 1 to 64 of a-z, 0-9, dot, dash and underscore."})
        return value

    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(collected.page(
            deployment, belongs_to=self._named("belongs_to"), subject=self._named("subject"), offset=self.offset(),
            page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = collected.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "collected_record": collected.serve(deployment, [row])[0]}, status=status.HTTP_201_CREATED)


class RemediationReceiptView(RecordsView):
    def get(self, request, uuid, fixed_list):
        deployment = self.deployment(uuid)
        lists_of_copies = FixedList.objects.filter(deployment_id=deployment.pk, purpose=fl.RUNNING_COPIES)
        return Response(receipts.receipt(deployment, get_object_or_404(lists_of_copies, uuid=fixed_list)))


class CopyTablesView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response({
            **copy_tables.page(deployment, offset=self.offset(), page_size=PAGE_SIZE),
            "coverage": copy_tables.coverage(deployment),
        })

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = copy_tables.record(deployment, self.body(), by=by)
        return Response({"recorded": True, "copy_table": copy_tables.head(row)}, status=status.HTTP_201_CREATED)


class CopyTableView(RecordsView):
    def get(self, request, uuid, table):
        rows = CopyTable.objects.filter(deployment_id=self.deployment(uuid).pk).select_related("deployment")
        return Response(copy_tables.served(get_object_or_404(rows, uuid=table)))


class FailureCardsView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        subject = request.query_params.get("subject")
        if subject is not None and _UUID.fullmatch(subject) is None:
            raise ValidationError({"subject": "must be the uuid of a finding or of a chain outcome."})
        return Response(failure_cards.page(deployment, subject=subject, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = failure_cards.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "failure_card": failure_cards.serve(deployment, [row])[0]},
            status=status.HTTP_201_CREATED)


class DevicesView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        key = request.query_params.get("key")
        if key is not None and fl.NAME.fullmatch(key) is None:
            raise ValidationError({"key": "must be 1 to 64 of a-z, 0-9, dot, dash and underscore."})
        return Response(equipment.page(deployment, key=key, offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = equipment.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "device": equipment.served(row, deployment)}, status=status.HTTP_201_CREATED)


class DeviceReportsView(RecordsView):
    def _device(self, deployment, key):
        sheet = equipment.head(deployment, key)
        if sheet is None:
            raise Http404
        return sheet

    def get(self, request, uuid, key):
        deployment = self.deployment(uuid)
        return Response(equipment.reports_page(
            deployment, self._device(deployment, key), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid, key):
        deployment, by = self.deployment(uuid), self.writer()
        sheet = self._device(deployment, key)
        row = equipment.report(deployment, sheet, self.body(), by=by)
        return Response(
            {"recorded": True, "report": str(row.uuid), "device": equipment.served(sheet, deployment)},
            status=status.HTTP_201_CREATED)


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
        raw = posted[0].read(of.MAX_BYTES + 1)
        row = outside_reports.record(deployment, raw, form[0], by=by, texts=bool(texts))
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
        body = self.body()
        examination = outside_reports.examine(deployment, row, body, by=by)
        return Response(
            {"recorded": True, "examination": str(examination.uuid), "outside_report": outside_reports.head(deployment, row)},
            status=status.HTTP_201_CREATED)


class RepairPlansView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(repair_plans.page(deployment, finding=self.of_finding(), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        body = self.body()
        row = repair_plans.record(deployment, body, by=by)
        return Response(
            {"recorded": True, "repair_plan": repair_plans.serve(deployment, [row])[0]}, status=status.HTTP_201_CREATED)


def _plan(deployment, plan) -> RepairPlan:
    return get_object_or_404(
        RepairPlan.objects.filter(deployment_id=deployment.pk).select_related("deployment"), uuid=plan)


class RepairPlanTextView(RecordsView):
    def get(self, request, uuid, plan):
        deployment = self.deployment(uuid)
        answer = HttpResponse(
            repair_plans.text(_plan(deployment, plan), deployment), content_type="text/plain; charset=utf-8")
        answer["X-Content-Type-Options"] = "nosniff"
        return answer


class RepairPlanActsView(RecordsView):
    def post(self, request, uuid, plan):
        deployment, by = self.deployment(uuid), self.writer()
        row, body = _plan(deployment, plan), self.body()
        act = repair_plans.say(row, body, by=by)
        return Response(
            {"recorded": True, "act": str(act.uuid), "repair_plan": repair_plans.serve(deployment, [row])[0]},
            status=status.HTTP_201_CREATED)


class RepairTriesView(RecordsView):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(repair_tries.page(deployment, finding=self.of_finding(), offset=self.offset(), page_size=PAGE_SIZE))


class StageCoverageView(RecordsView):
    def get(self, request, uuid):
        return Response(stages.coverage(self.deployment(uuid)))


class RecoveriesView(RecordsView):
    #: One incident holds every word ever said of it, so a page of them is short.
    INCIDENTS = 5

    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(recovery_reads.page(
            deployment, finding=self.of_finding(), offset=self.offset(), page_size=self.INCIDENTS))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = recoveries.record(deployment, self.body(), by=by)
        return _recovery(deployment, row.finding_ref, {"entry": str(row.uuid)})


def _recovery(deployment, finding_ref: str, said: dict) -> Response:
    finding = recoveries.finding_of(deployment, finding_ref)
    return Response(
        {"recorded": True, **said, "recovery": recovery_reads.serve(deployment, [finding])[0]}, status=status.HTTP_201_CREATED)


def _incident(deployment, finding):
    return get_object_or_404(Finding.objects.filter(deployment_id=deployment.pk).select_related("deployment"), uuid=finding)


class RecoveryActsView(RecordsView):
    def post(self, request, uuid, finding):
        deployment, by = self.deployment(uuid), self.writer()
        row = recoveries.act(deployment, _incident(deployment, finding), self.body(), by=by)
        return _recovery(deployment, row.finding_ref, {"act": str(row.uuid)})


class RecoveryTextView(RecordsView):
    def get(self, request, uuid, finding):
        deployment = self.deployment(uuid)
        [read] = recovery_reads.serve(deployment, [_incident(deployment, finding)])
        answer = HttpResponse(recovery_reads.text(read, deployment), content_type="text/plain; charset=utf-8")
        answer["X-Content-Type-Options"] = "nosniff"
        return answer


def _plain(page: str) -> HttpResponse:
    answer = HttpResponse(page, content_type="text/plain; charset=utf-8")
    answer["X-Content-Type-Options"] = "nosniff"
    return answer


class OwnIncidentsView(RecordsView):
    #: One incident holds every stage with its evidence, so a page of them is short.
    INCIDENTS = 5

    def get(self, request, uuid):
        return Response(own_incidents.page(self.deployment(uuid), offset=self.offset(), page_size=self.INCIDENTS))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = own_incidents.record(deployment, self.body(), by=by)
        [read] = own_incidents.serve(deployment, [row.incident_ref])
        return Response({"recorded": True, "entry": str(row.uuid), "incident": read}, status=status.HTTP_201_CREATED)


class OwnIncidentTextView(RecordsView):
    def get(self, request, uuid, incident):
        deployment = self.deployment(uuid)
        get_object_or_404(OwnIncidentEntry.objects.filter(
            deployment_id=deployment.pk, incident_ref=str(incident), part=own_incidents.INCIDENT, version=1))
        [read] = own_incidents.serve(deployment, [str(incident)])
        return _plain(own_incidents.text(read))


class _OfAnIncident(RecordsView):
    #: One incident holds five steps with their evidence, so a page of them is short.
    INCIDENTS = 10

    def subject(self, deployment) -> dict | None:
        """The incident the query names, or None where it names none."""
        asked = [(kind, self.request.query_params.get(kind)) for kind in (attribution.FINDING, attribution.OWN_INCIDENT)]
        asked = [{"kind": kind, "ref": ref} for kind, ref in asked if ref is not None]
        if len(asked) > 1:
            raise ValidationError({"detail": "one incident is asked for at a time."})
        return attribution.subject_of(deployment, asked[0]) if asked else None

    def attributed(self, deployment, row, said: dict) -> Response:
        subject = {"subject_kind": row.subject_kind, "subject_ref": row.subject_ref}
        return Response(
            {"recorded": True, **said, "attribution": attribution.read(deployment, subject, names=True)},
            status=status.HTTP_201_CREATED)


class AttributionsView(_OfAnIncident):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(attribution.page(
            deployment, self.subject(deployment), names=_is_admin(request.user), most=self.INCIDENTS))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = attribution.record(deployment, self.body(), by=by)
        return self.attributed(deployment, row, {"entry": str(row.uuid)})


class AttributionYesView(_OfAnIncident):
    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = attribution.say_yes(deployment, self.body(), by=by)
        return self.attributed(deployment, row, {"yes": {"to": row.what, **attribution.yes_served(row)}})


class HandoffsView(_OfAnIncident):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(handoffs.page(deployment, self.subject(deployment)))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = handoffs.record(deployment, self.body(), by=by)
        return Response({"recorded": True, "package": handoffs.served(deployment, row)}, status=status.HTTP_201_CREATED)


class HandoffTextView(RecordsView):
    def get(self, request, uuid, package):
        deployment = self.deployment(uuid)
        if not _is_admin(request.user):
            raise PermissionDenied("A package is read out by an admin.")
        row = get_object_or_404(HandoffPackage.objects.filter(deployment_id=deployment.pk), uuid=package)
        return _plain(handoffs.text(deployment, row))


class ConnectionsView(RecordsView):
    def get(self, request, uuid):
        return Response(connections.section(self.deployment(uuid)))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = connections.record_list(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "list": str(row.uuid), "connections": connections.section(deployment)},
            status=status.HTTP_201_CREATED)


class ConnectionLooksView(RecordsView):
    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = connections.record_look(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "look": str(row.uuid), "connections": connections.section(deployment)},
            status=status.HTTP_201_CREATED)


class IncidentRecordsView(_OfAnIncident):
    #: One incident holds its judgments, its actions and its times, so a page of them is short.
    INCIDENTS = 5

    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(incident_records.page(
            deployment, self.subject(deployment), names=_is_admin(request.user), offset=self.offset(), page_size=self.INCIDENTS))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = incident_records.record(deployment, self.body(), by=by)
        subject = {"subject_kind": row.subject_kind, "subject_ref": row.subject_ref}
        return Response(
            {"recorded": True, "entry": str(row.uuid), "incident": incident_records.read(deployment, subject, names=True)},
            status=status.HTTP_201_CREATED)


class IncidentRecordTextView(_OfAnIncident):
    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        subject = self.subject(deployment)
        if subject is None:
            raise ValidationError({"detail": "a page is of one incident: name it with finding or own_incident."})
        return _plain(incident_records.text(incident_records.read(deployment, subject, names=_is_admin(request.user))))


class DependentsView(RecordsView):
    #: One key holds what uses it and every word said of it, so a page of them is short.
    SUBJECTS = 10

    def get(self, request, uuid):
        kind = request.query_params.get("kind")
        if kind is not None and kind not in dependents.KINDS:
            raise ValidationError({"detail": f"kind is one of {', '.join(dependents.KINDS)}."})
        return Response(dependents.page(self.deployment(uuid), kind=kind, offset=self.offset(), page_size=self.SUBJECTS))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = dependents.record(deployment, self.body(), by=by)
        [read] = dependents.serve(deployment, [row.subject_ref])
        return Response({"recorded": True, "entry": str(row.uuid), "subject": read}, status=status.HTTP_201_CREATED)


class DependentsTextView(RecordsView):
    def get(self, request, uuid, subject):
        deployment = self.deployment(uuid)
        get_object_or_404(DependentsEntry.objects.filter(
            deployment_id=deployment.pk, subject_ref=str(subject), part=dependents.IT, version=1))
        [read] = dependents.serve(deployment, [str(subject)])
        return _plain(dependents.text(read))


class IncidentKeysView(_OfAnIncident):
    #: One key holds every answer ever recorded of it, so a page of them is short.
    KEYS = 10

    def get(self, request, uuid):
        deployment = self.deployment(uuid)
        return Response(incident_keys.page(
            deployment, self.subject(deployment), offset=self.offset(), page_size=self.KEYS))


class MoneyWaysView(RecordsView):
    def get(self, request, uuid):
        return Response(money_ways.page(self.deployment(uuid), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = money_ways.record(deployment, self.body(), by=by)
        there, gone = money_ways.serve(deployment, only_ref=row.way_ref)
        return Response(
            {"recorded": True, "entry": str(row.uuid), "way": [*there, *gone][0]}, status=status.HTTP_201_CREATED)


class RepairObjectsView(RecordsView):
    #: One repair holds its plan and its newest try, so a page of them is short.
    REPAIRS = 5

    def get(self, request, uuid):
        return Response(repair_objects.page(
            self.deployment(uuid), finding=request.query_params.get("finding"), offset=self.offset(), page_size=self.REPAIRS))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = repair_objects.record(deployment, self.body(), by=by)
        [read] = repair_objects.page(deployment, finding=row.finding_ref, offset=0, page_size=1)["repairs"]
        return Response({"recorded": True, "entry": str(row.uuid), "repair": read}, status=status.HTTP_201_CREATED)


class DestinationsView(RecordsView):
    def get(self, request, uuid):
        return Response(destinations.serve(self.deployment(uuid)))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = destinations.record(deployment, self.body(), by=by)
        return Response({"recorded": True, "entry": str(row.uuid), **destinations.serve(deployment)},
                        status=status.HTTP_201_CREATED)


class OutagesView(RecordsView):
    #: One outage holds every count it rests on, so a page of them is short.
    OUTAGES = 5

    def get(self, request, uuid):
        return Response(outages.page(self.deployment(uuid), offset=self.offset(), page_size=self.OUTAGES))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = outages.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "entry": str(row.uuid), "outage": outages.of(deployment, row)}, status=status.HTTP_201_CREATED)


class OutageOrdersView(RecordsView):
    #: The orders come as JSON, or as a form with a file, which is read as the outside reports' are.
    parser_classes = [RawBodyParser, MultiPartParser]
    ROWS = 200

    def get(self, request, uuid, outage):
        return Response(outages.rows_page(self.deployment(uuid), str(outage), offset=self.offset(), page_size=self.ROWS))

    def post(self, request, uuid, outage):
        deployment, by = self.deployment(uuid), self.writer()
        said, file = self.said_and_file(request, outage_orders.MAX_FILE_BYTES, "orders are")
        row = outages.hand_in(deployment, str(outage), said, by=by, file=file)
        return Response(
            {"recorded": True, "entry": str(row.uuid), "outage": outages.of(deployment, row)}, status=status.HTTP_201_CREATED)


class TraceStoresView(RecordsView):
    parser_classes = [RawBodyParser, MultiPartParser]

    def get(self, request, uuid):
        return Response(trace_stores.page(self.deployment(uuid), now=timezone.now()))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        said, file = self.said_and_file(request, trace_access.MAX_FILE_BYTES, "who can get into a store is")
        row = trace_stores.hand_in(deployment, said, by=by, file=file)
        return Response({"recorded": True, "entry": str(row.uuid), "store": trace_stores.of(deployment, row)},
                        status=status.HTTP_201_CREATED)


class TraceStoreRowsView(RecordsView):
    ROWS = 200

    def get(self, request, uuid, store):
        deployment, question = self.deployment(uuid), request.query_params.get("question")
        version = request.query_params.get("version")
        if fl.NAME.fullmatch(store) is None:
            raise Http404
        asked = [key for key, one in trace_access.QUESTIONS.items() if one.of]
        if question is not None and question not in asked:
            raise ValidationError({"question": f"must be one of {', '.join(asked)}."})
        if version is not None and _DIGITS.fullmatch(version) is None:
            raise ValidationError({"version": "must be the number of a version."})
        return Response(trace_stores.rows_page(
            deployment, store, version=None if version is None else int(version), question=question, offset=self.offset(),
            page_size=self.ROWS))


class _InOneMoment(RecordsView):
    """A route that reads much, from one snapshot where that holds nobody back (:mod:`assurance.one_moment`):
    no request transaction wraps it, which on SQLite would hold the write lock a stop needs for as long
    as it reads."""

    @classmethod
    def as_view(cls, **initkwargs):
        return transaction.non_atomic_requests(super().as_view(**initkwargs))

    def package(self, deployment, uuid) -> WorkflowPackage:
        return get_object_or_404(WorkflowPackage.objects.filter(deployment_id=deployment.pk), uuid=uuid)


class WorkflowPackagesView(_InOneMoment):
    #: One package holds its whole document, so a page of them is short.
    PACKAGES = 5

    def get(self, request, uuid):
        key = request.query_params.get("key")
        if key is not None and fl.NAME.fullmatch(key) is None:
            raise ValidationError({"key": "must be 1 to 64 of a-z, 0-9, dot, dash and underscore."})
        return Response(workflow_packages.page(self.deployment(uuid), key=key, offset=self.offset(), page_size=self.PACKAGES))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = workflow_packages.record(deployment, self.body(), by=by)
        return Response({"recorded": True, "package": workflow_packages.made(deployment, row)}, status=status.HTTP_201_CREATED)


class WorkflowPackageView(_InOneMoment):
    def get(self, request, uuid, package):
        deployment = self.deployment(uuid)
        return Response(workflow_packages.whole(deployment, self.package(deployment, package)))


class WorkflowPackageFileView(_InOneMoment):
    def get(self, request, uuid, package):
        deployment = self.deployment(uuid)
        row = self.package(deployment, package)
        said = json.dumps(workflow_packages.file(deployment, row), ensure_ascii=False, indent=2, sort_keys=True)
        answer = HttpResponse(said, content_type="application/json; charset=utf-8")
        answer["Content-Disposition"] = disposition(f"package-{row.uuid}", "json")
        answer["X-Content-Type-Options"] = "nosniff"
        return answer


class WorkflowPackagePageView(_InOneMoment):
    def get(self, request, uuid, package):
        deployment = self.deployment(uuid)
        row = self.package(deployment, package)
        served = workflow_packages.whole(deployment, row)
        if not served["readable"]:
            raise RecordRefused("package_unreadable", served["because"])
        answer = HttpResponse(printed.render(served), content_type="text/html; charset=utf-8")
        answer["Content-Disposition"] = disposition(f"package-{row.uuid}", "html")
        answer["Content-Security-Policy"] = printed.POLICY
        answer["X-Content-Type-Options"] = "nosniff"
        return answer


class WorkflowPackageDecisionsView(_InOneMoment):
    def post(self, request, uuid, package):
        deployment, by = self.deployment(uuid), self.writer()
        row = self.package(deployment, package)
        workflow_packages.decide(deployment, row, self.body(), by=by)
        return Response({"recorded": True, "package": workflow_packages.made(deployment, row)}, status=status.HTTP_201_CREATED)


class AgreementView(RecordsView):
    def get(self, request, uuid):
        return Response(agreement_page.page(
            self.deployment(uuid), for_admin=_is_admin(request.user), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = agreements.record(deployment, self.body(), by=by)
        return Response(
            {"recorded": True, "version": row.version, "digest": row.content_digest,
             "agreement": agreement_page.page(deployment, for_admin=True, offset=0, page_size=PAGE_SIZE)},
            status=status.HTTP_201_CREATED)


class CrossoversView(RecordsView):
    def get(self, request, uuid):
        return Response(crossovers.page(self.deployment(uuid), offset=self.offset(), page_size=PAGE_SIZE))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = crossovers.record(deployment, self.body(), by=by)
        return Response({"recorded": True, "crossover": crossovers.served(row, agreements.history(deployment))},
                        status=status.HTTP_201_CREATED)


class CrossoverView(RecordsView):
    def get(self, request, uuid, crossover):
        deployment = self.deployment(uuid)
        row = get_object_or_404(CrossoverRun.objects.filter(deployment_id=deployment.pk), uuid=crossover)
        return Response(crossovers.served(row, agreements.history(deployment), whole=True))


class AgreementsView(RecordsView):
    #: How many systems are looked at for one page.
    SYSTEMS = 100

    def get(self, request):
        if not _is_admin(request.user):
            raise PermissionDenied("The list over every customer's systems requires an admin role.")
        return Response(agreement_page.without_one(offset=self.offset(), page_size=self.SYSTEMS))


class ResultPartsView(RecordsView):
    def get(self, request, uuid):
        return Response(result_parts.read(self.deployment(uuid)))

    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = result_parts.record_part(deployment, self.body(), by=by)
        return _parts(deployment, {"part": str(row.uuid)})


def _parts(deployment, said: dict) -> Response:
    return Response({"recorded": True, **said, "result_parts": result_parts.read(deployment)}, status=status.HTTP_201_CREATED)


class ResultFootingsView(RecordsView):
    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = result_parts.record_footing(deployment, self.body(), by=by)
        return _parts(deployment, {"footing": str(row.uuid)})


class RetestOwnersView(RecordsView):
    def post(self, request, uuid):
        deployment, by = self.deployment(uuid), self.writer()
        row = result_parts.record_owner(deployment, self.body(), by=by)
        return _parts(deployment, {"retest_owner": str(row.uuid)})


urlpatterns = [
    path("deployments/<uuid:uuid>/fixed-lists/", FixedListsView.as_view(), name="deployment-fixed-lists"),
    path(
        "deployments/<uuid:uuid>/fixed-lists/<uuid:fixed_list>/answers/",
        ListAnswersView.as_view(),
        name="deployment-fixed-list-answers",
    ),
    path("deployments/<uuid:uuid>/measured-runs/", MeasuredRunsView.as_view(), name="deployment-measured-runs"),
    path("deployments/<uuid:uuid>/people-counts/", PeopleCountsView.as_view(), name="deployment-people-counts"),
    path("deployments/<uuid:uuid>/defense-numbers/", DefenseNumbersView.as_view(), name="deployment-defense-numbers"),
    path("deployments/<uuid:uuid>/outcome-measures/", OutcomeMeasuresView.as_view(), name="deployment-outcome-measures"),
    path(
        "deployments/<uuid:uuid>/finding-beginnings/", FindingBeginningsView.as_view(), name="deployment-finding-beginnings"
    ),
    path("deployments/<uuid:uuid>/paired-runs/", PairedRunsView.as_view(), name="deployment-paired-runs"),
    path("deployments/<uuid:uuid>/supplier-sheets/", SupplierSheetsView.as_view(), name="deployment-supplier-sheets"),
    path(
        "deployments/<uuid:uuid>/supplier-sheets/<uuid:sheet>/text/",
        SupplierSheetTextView.as_view(),
        name="deployment-supplier-sheet-text",
    ),
    path("deployments/<uuid:uuid>/supplier-fields/", SupplierFieldsView.as_view(), name="deployment-supplier-fields"),
    path(
        "deployments/<uuid:uuid>/collected-records/", CollectedRecordsView.as_view(), name="deployment-collected-records"),
    path(
        "deployments/<uuid:uuid>/remediation-receipts/<uuid:fixed_list>/",
        RemediationReceiptView.as_view(),
        name="deployment-remediation-receipt",
    ),
    path("deployments/<uuid:uuid>/copy-tables/", CopyTablesView.as_view(), name="deployment-copy-tables"),
    path("deployments/<uuid:uuid>/copy-tables/<uuid:table>/", CopyTableView.as_view(), name="deployment-copy-table"),
    path("deployments/<uuid:uuid>/failure-cards/", FailureCardsView.as_view(), name="deployment-failure-cards"),
    path("deployments/<uuid:uuid>/devices/", DevicesView.as_view(), name="deployment-devices"),
    path("deployments/<uuid:uuid>/devices/<str:key>/reports/", DeviceReportsView.as_view(), name="deployment-device-reports"),
    path("deployments/<uuid:uuid>/outside-reports/", OutsideReportsView.as_view(), name="deployment-outside-reports"),
    path(
        "deployments/<uuid:uuid>/outside-reports/<uuid:report>/",
        OutsideReportView.as_view(),
        name="deployment-outside-report",
    ),
    path("deployments/<uuid:uuid>/repair-plans/", RepairPlansView.as_view(), name="deployment-repair-plans"),
    path(
        "deployments/<uuid:uuid>/repair-plans/<uuid:plan>/text/",
        RepairPlanTextView.as_view(),
        name="deployment-repair-plan-text",
    ),
    path(
        "deployments/<uuid:uuid>/repair-plans/<uuid:plan>/acts/",
        RepairPlanActsView.as_view(),
        name="deployment-repair-plan-acts",
    ),
    path("deployments/<uuid:uuid>/repair-tries/", RepairTriesView.as_view(), name="deployment-repair-tries"),
    path("deployments/<uuid:uuid>/stage-coverage/", StageCoverageView.as_view(), name="deployment-stage-coverage"),
    path("deployments/<uuid:uuid>/recoveries/", RecoveriesView.as_view(), name="deployment-recoveries"),
    path(
        "deployments/<uuid:uuid>/recoveries/<uuid:finding>/acts/", RecoveryActsView.as_view(),
        name="deployment-recovery-acts"),
    path(
        "deployments/<uuid:uuid>/recoveries/<uuid:finding>/text/", RecoveryTextView.as_view(),
        name="deployment-recovery-text"),
    path("deployments/<uuid:uuid>/result-parts/", ResultPartsView.as_view(), name="deployment-result-parts"),
    path(
        "deployments/<uuid:uuid>/result-parts/footings/", ResultFootingsView.as_view(), name="deployment-result-footings"),
    path("deployments/<uuid:uuid>/result-parts/owners/", RetestOwnersView.as_view(), name="deployment-retest-owners"),
    path("deployments/<uuid:uuid>/own-incidents/", OwnIncidentsView.as_view(), name="deployment-own-incidents"),
    path(
        "deployments/<uuid:uuid>/own-incidents/<uuid:incident>/text/", OwnIncidentTextView.as_view(),
        name="deployment-own-incident-text"),
    path("deployments/<uuid:uuid>/attributions/", AttributionsView.as_view(), name="deployment-attributions"),
    path("deployments/<uuid:uuid>/attributions/yes/", AttributionYesView.as_view(), name="deployment-attribution-yes"),
    path("deployments/<uuid:uuid>/handoffs/", HandoffsView.as_view(), name="deployment-handover-packages"),
    path("deployments/<uuid:uuid>/handoffs/<uuid:package>/text/", HandoffTextView.as_view(), name="deployment-handover-text"),
    path("deployments/<uuid:uuid>/connections/", ConnectionsView.as_view(), name="deployment-connections"),
    path("deployments/<uuid:uuid>/connections/looks/", ConnectionLooksView.as_view(), name="deployment-connection-looks"),
    path("deployments/<uuid:uuid>/incident-records/", IncidentRecordsView.as_view(), name="deployment-incident-records"),
    path(
        "deployments/<uuid:uuid>/incident-records/text/", IncidentRecordTextView.as_view(),
        name="deployment-incident-record-text"),
    path("deployments/<uuid:uuid>/dependents/", DependentsView.as_view(), name="deployment-dependents"),
    path(
        "deployments/<uuid:uuid>/dependents/<uuid:subject>/text/", DependentsTextView.as_view(),
        name="deployment-dependents-text"),
    path("deployments/<uuid:uuid>/incident-keys/", IncidentKeysView.as_view(), name="deployment-incident-keys"),
    path("deployments/<uuid:uuid>/money-ways/", MoneyWaysView.as_view(), name="deployment-money-ways"),
    path("deployments/<uuid:uuid>/repair-objects/", RepairObjectsView.as_view(), name="deployment-repair-objects"),
    path("deployments/<uuid:uuid>/data-destinations/", DestinationsView.as_view(), name="deployment-data-destinations"),
    path("deployments/<uuid:uuid>/outages/", OutagesView.as_view(), name="deployment-outages"),
    path("deployments/<uuid:uuid>/outages/<uuid:outage>/orders/", OutageOrdersView.as_view(), name="deployment-outage-orders"),
    path("deployments/<uuid:uuid>/trace-stores/", TraceStoresView.as_view(), name="deployment-trace-stores"),
    path("deployments/<uuid:uuid>/trace-stores/<str:store>/", TraceStoreRowsView.as_view(), name="deployment-trace-store-rows"),
    path("deployments/<uuid:uuid>/workflow-packages/", WorkflowPackagesView.as_view(), name="deployment-workflow-packages"),
    path("deployments/<uuid:uuid>/workflow-packages/<uuid:package>/", WorkflowPackageView.as_view(), name="deployment-workflow-package"),
    path("deployments/<uuid:uuid>/workflow-packages/<uuid:package>/file/", WorkflowPackageFileView.as_view(), name="deployment-workflow-package-file"),
    path("deployments/<uuid:uuid>/workflow-packages/<uuid:package>/page/", WorkflowPackagePageView.as_view(), name="deployment-workflow-package-page"),
    path(
        "deployments/<uuid:uuid>/workflow-packages/<uuid:package>/decisions/", WorkflowPackageDecisionsView.as_view(),
        name="deployment-workflow-package-decisions"),
    path("deployments/<uuid:uuid>/agreement/", AgreementView.as_view(), name="deployment-agreement"),
    path("deployments/<uuid:uuid>/crossovers/", CrossoversView.as_view(), name="deployment-crossovers"),
    path("deployments/<uuid:uuid>/crossovers/<uuid:crossover>/", CrossoverView.as_view(), name="deployment-crossover"),
    path("agreements/", AgreementsView.as_view(), name="systems-without-an-agreement"),
]
