"""The routes of :mod:`assurance.contracts`, under ``/api/assurance/`` in a guard of their own.

- ``GET  contracts/``: every record with what it covers now, what was taken back, and whom Athena learns from
  (administrators, analysts).
- ``POST contracts/``: ``{"record": <the signed envelope>}`` enters one (administrators). 201, or the reason.
- ``POST contracts/take-back/``: ``{"customer", "everything" | "boxes", "operations", "hosts", "way", "words"}``: what
  a customer takes back, by whoever of our people heard it (administrators, analysts). In force with the answer, which
  names the tests that still run against that customer's systems: it stops none of them.
- ``GET  contracts/engagements/``: what the records say of each engagement the person may see.

A refusal has a ``code`` and one sentence, and nothing is stored. None of these is a stop, and no stop reads what
they write (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

import logging

from django.db import DatabaseError
from django.urls import path
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdminOrAnalyst
from assurance.scan_permissions.showing import _by, _names

from . import learning, register, standing, words
from .models import ContractRecord

logger = logging.getLogger(__name__)
NOT_STORED = (
    "It could not be stored, so nothing is taken back yet. Send it again. Stop on the scan's page ends a running test "
    "at once and needs none of this."
)


def _who(row: ContractRecord, part: str, key: str) -> str:
    """The person a key is filed for, or the key where none is."""
    import json

    from django.conf import settings
    from mythos_core.outcome import key_id_for

    held = getattr(settings, "CONTRACT_KEYS", "") or "{}"
    try:
        filed = (json.loads(held) if isinstance(held, str) else held).get(part) or {}
        for person, keys in filed.items():
            if any(key_id_for(bytes.fromhex(one)) == key for one in keys):
                return person
    except (ValueError, TypeError, AttributeError):
        logger.warning("the keys enrolled for records of contracts could not be read")
    return key


def _shown(one: standing.Standing, names: dict) -> dict:
    document, row = one.row.document, one.row
    lost = {}
    for back in reversed(one.back):
        for box in back.document["boxes"]:
            lost.setdefault(box, back.recorded_at)
    return {
        "uuid": str(row.uuid),
        "digest": row.digest,
        "customer": row.customer,
        "state": one.state,
        "says": words.STATES[one.state],
        "from": document["term"]["not_before"],
        "until": one.ends,
        "hosts": document["hosts"],
        "added": [{"hosts": each.document["hosts"], "day": each.document["notice"]["day"]} for each in one.added],
        "hosts_taken_back": sorted({host for back in one.back for host in back.document["hosts"]}),
        "operations": document["operations"],
        "operations_taken_back": sorted({slug for back in one.back for slug in back.document["operations"]}),
        "boxes": [
            {
                "id": box,
                "title": title,
                "given": words.is_given(one.boxes[box]),
                "now": words.said(box, one.boxes[box]),
                "agreed": words.said(box, document["boxes"][box]),
                "taken_back_at": lost.get(box),
            }
            for box, title in words.BOXES.items()
        ],
        "contract": {
            "digest": document["contract"]["digest"],
            "signed_on": document["contract"]["signed_on"],
            "signed_by": words.SIGNERS.get(document["contract"]["signed_by"], "Not said"),
        },
        "proof": None if one.proof is None else words.PROOF[one.proof],
        "read_by": _who(row, "readers", document["read_by"]),
        "checked_by": _who(row, "checkers", document["checked_by"]),
        "urgent_contact": document["urgent_contact"],
        "recorded": {"at": row.recorded_at, "by": _by(row.recorded_by_ref, names)},
    }


def _taken(row: ContractRecord, names: dict) -> dict:
    document = row.document
    return {
        "uuid": str(row.uuid),
        "digest": row.digest,
        "customer": row.customer,
        "everything": document["everything"],
        "boxes": [words.BOXES.get(box, box) for box in document["boxes"]],
        "operations": document["operations"],
        "hosts": document["hosts"],
        "way": words.WAYS.get(document["way"], words.WAYS["not_said"]),
        "words": row.words,
        "signed": row.envelope is not None,
        "at": row.recorded_at,
        "by": _by(row.recorded_by_ref, names),
    }


def page(user) -> dict:
    stands = standing.records()
    taken = list(ContractRecord.objects.filter(kind=ContractRecord.TAKEN_BACK))
    names = _names([one.row.recorded_by_ref for one in stands] + [row.recorded_by_ref for row in taken])
    admin = bool(user.is_admin)
    return {
        "contracts": [_shown(one, names) for one in stands],
        "taken_back": [_taken(row, names) for row in taken],
        "cannot": register.why_no_record(),
        "words": {"boxes": dict(words.BOXES), "ways": {k: v for k, v in words.WAYS.items() if k != "not_said"}},
        "you": {"may_enter": admin, "may_take_back": True},
    }


def _told_of_learning() -> dict:
    """Whom Athena learns from, and why the engine is not told, where it is not."""
    from assurance.scan_permissions import signing

    told = signing.engine_says()
    if told.why is None and told.learning:
        engine = None
    else:
        engine = f"The engine is not told, so it goes on learning from every test. {told.why or signing.NO_LEARNING}."
    return {"says": learning.says(), "engine": engine}


def _still_running(customer: str) -> list[dict]:
    """The tests that run against a host any record of ``customer`` names."""
    from mythos_core.testing_receipt import host_in_scope

    from assurance.scan_permissions.asking import host_of
    from pentest.models import PentestScan

    hosts = [
        host for row in ContractRecord.objects.filter(customer=customer).exclude(kind=ContractRecord.TAKEN_BACK)
        for host in row.document["hosts"]
    ]
    running = PentestScan.objects.filter(status__in=[PentestScan.STATUS_PENDING, PentestScan.STATUS_UNKNOWN])
    out = []
    for scan in running.defer("engine_response").order_by("-pk") if hosts else ():
        try:
            named = host_in_scope(host_of(scan), hosts)
        except ValueError:
            named = False
        if named:
            out.append({"uuid": str(scan.uuid), "target": scan.target_shown})
    return out


class _View(APIView):
    permission_classes = [IsAdminOrAnalyst]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def handle_exception(self, exc):
        if isinstance(exc, register.Refused):
            return Response({"code": exc.code, "detail": exc.reason, "stored": False}, status=exc.status)
        return super().handle_exception(exc)

    def body(self, *allowed: str) -> dict:
        body = self.request.data
        if not isinstance(body, dict):
            raise register.Refused(400, "malformed", "Nothing was stored: the request is one object.")
        unknown = sorted(str(name)[:60] for name in body if name not in allowed)
        if unknown:
            raise register.Refused(400, "field_unrecognised", f"Nothing was stored. It takes {', '.join(allowed)}; not {unknown[0]}.")
        return body


class ContractsView(_View):
    def get(self, request):
        return Response({**page(request.user), "learning": _told_of_learning()})

    def post(self, request):
        if not request.user.is_admin:
            raise register.Refused(403, "administrators_only", "Only an administrator records a contract.")
        register.enter(request.user, self.body("record").get("record"))
        return Response(page(request.user), status=201)


class CustomerTakesBackView(_View):
    def post(self, request):
        body = self.body("customer", "everything", "boxes", "operations", "hosts", "way", "words")
        try:
            row = register.take_back(request.user, body)
        except DatabaseError:
            logger.exception("what a customer took back could not be stored")
            raise register.Refused(503, "not_stored", NOT_STORED) from None
        # It is in force. What follows only says more, and takes nothing back where it fails.
        try:
            running, shown = _still_running(row.customer), page(request.user)
        except (DatabaseError, LookupError, TypeError, ValueError):
            logger.exception("what runs for a customer who took something back could not be read")
            running, shown = None, None
        # The engine is not asked here: a Stop of the console may go with this answer.
        lost = row.document["everything"] or learning.BOX in row.document["boxes"]
        return Response({
            "taken_back": _taken(row, _names([row.recorded_by_ref])), "still_running": running, "page": shown,
            "learned_before": learning.LEARNED_BEFORE if lost else None,
        }, status=201)


class EngagementsView(_View):
    def get(self, request):
        from pentest.views import engagements_visible_to

        stands = [one for one in standing.records() if one.in_force]
        return Response(
            {"engagements": {str(one.pk): standing.of_engagement(one, stands) for one in engagements_visible_to(request.user)}}
        )


urlpatterns = [
    path("contracts/", ContractsView.as_view(), name="contracts"),
    path("contracts/take-back/", CustomerTakesBackView.as_view(), name="contracts-take-back"),
    path("contracts/engagements/", EngagementsView.as_view(), name="contracts-engagements"),
]
