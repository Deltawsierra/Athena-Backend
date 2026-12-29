"""Findings of who can read what an AI was asked, made of the lists a customer handed in.

``POST deployments/<uuid>/trace-store-findings/`` (an admin) makes a finding of each question that
reads "yes" for a store (:data:`assurance.records.trace_access.QUESTIONS`), and never does so by
itself. They are findings like any other: the release decision reads them as it does all others, and
is refreshed with them in one transaction. That is why this is not in :mod:`assurance.records`, where
nothing moves a finding or a decision.

Asked again it opens none twice, and one that a person settled stays as they left it. It closes none:
a list that no longer shows something is the customer's word, so the finding is named for a person to
close. "Not known" makes no finding, and neither does a store nobody has read out.

No stop, pause, revoke or withdrawal runs through this or waits for it.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC

from django.db import transaction
from django.urls import path
from django.utils import timezone
from rest_framework.response import Response

from .models import RESOLVED_FINDING_STATUSES, Finding
from .records import trace_access as ta
from .records import trace_stores
from .records.api import RecordsView
from .records.models import TraceStoreAccess
from .views import _refresh_stored_decision

FINDING = "trace_store."


def _fingerprint(question: str, store: str) -> str:
    return hashlib.sha256(f"{FINDING}{question}|{store}".encode()).hexdigest()


def findings(deployment) -> dict:
    """Make a finding of each question that reads yes for a store, or refresh the one there is. Run
    in the caller's transaction, which refreshes the decision as well. It names nobody: who is meant
    is read in the store's list, by those who may read it."""
    now, live = timezone.now(), set()
    counts: dict[str, object] = {"created": 0, "updated": 0, "settled_by_a_person": 0}
    for row in trace_stores.newest(deployment):
        for one in ta.answers(trace_stores.document_of(row), now.astimezone(UTC).date(), trace_stores.UNREADABLE):
            named = ta.QUESTIONS[one["question"]].finding
            if named is None or one["reads"] != ta.YES:
                continue
            fingerprint = _fingerprint(one["question"], row.store)
            live.add(fingerprint)
            fields = {
                "finding_type": f"{FINDING}{one['question']}", "title": f"{named[0]}: {row.store}", "severity": named[1],
                "location": row.store, "last_seen": now, "raw": _raw(row, one)}
            # No confidence is given: what a list says was counted, and how sure the list is nobody measured.
            finding, created = Finding.objects.get_or_create(
                deployment=deployment, fingerprint=fingerprint, defaults={**fields, "first_seen": now})
            if created:
                counts["created"] += 1
                continue
            for name, value in fields.items():
                setattr(finding, name, value)
            finding.save(update_fields=[*fields, "updated_at"])
            counts["settled_by_a_person" if finding.status in RESOLVED_FINDING_STATUSES else "updated"] += 1
    gone = (deployment.findings.filter(finding_type__startswith=FINDING).exclude(fingerprint__in=live)
            .exclude(status__in=RESOLVED_FINDING_STATUSES).order_by("id"))
    counts["no_longer_shown"] = [{"finding": str(one.uuid), "title": one.title} for one in gone]
    return counts


def _raw(row: TraceStoreAccess, one: Mapping) -> dict:
    return {"machine_managed": True, "trace_store": {
        "store": row.store, "question": one["question"], "count": one["count"], "not_known": one["not_known"], "of": one["of"],
        "true_for": one["true_for"], "version": row.version, "digest": row.content_digest, "word": trace_stores.WORD}}


class TraceStoreFindingsView(RecordsView):
    def post(self, request, uuid):
        deployment, _ = self.deployment(uuid), self.writer()
        with transaction.atomic():
            counts = findings(deployment)
            _refresh_stored_decision(deployment)
        return Response({"recorded": True, **counts})


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/trace-store-findings/", TraceStoreFindingsView.as_view(), name="deployment-trace-store-findings"),
]
