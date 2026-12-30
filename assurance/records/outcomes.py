"""The three measures read from a deployment's records, and the two records they need.

:func:`reading` is one read of one window. It writes nothing, holds no transaction, and says
beside each time whose clock it is from. :func:`state_beginning` and :func:`record_pairs` each
write one row, checked first. What the figures mean is :mod:`assurance.records.outcome_measures`;
nothing here counts, rounds or fills in.

What each time is, and who wrote it:

- found: ``Finding.first_seen``, when this service stored the scan's result, on its own
  clock. It is not when the engine saw the weakness;
- answered: the first step a person took on the finding, a remediation step or a change of
  its status, on this service's clock;
- held back: the first change of its status to contained that a person made;
- not seen on a retest: when this service collected the first retest that read closed and
  that no later retest found open again. Collected, and not checked: both ends are then on
  one clock;
- a Stop: when it was asked of this service, and when the engine answered it.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone
from mythos_core import outcome as oc

from assurance import ingest
from assurance.incident_scope import person_ref
from assurance.models import Finding
from assurance.one_moment import in_whole_batches

from . import evidence as ev
from . import outcome_measures as om
from . import paired_inputs as pi
from . import run_inputs as ri
from .models import FindingBeginning, PairedRun
from .refusals import RecordRefused, only

DEFAULT_WINDOW = timedelta(days=90)
MAX_WINDOW = timedelta(days=366)
#: More findings than this in a window are not measured: part of them is not a measure.
MAX_FINDINGS = 2000
#: How many of the deployment's newest finished scans are read for one that looked before.
MAX_LOOKS = 40

CLOCKS = {
    "found": "this service, when it stored the scan's result; not when the engine saw it",
    "answered": "this service, when a person first acted on the finding",
    "held_back": "this service, when a person marked the finding contained",
    "not_seen_on_retest": "this service, when it collected the retest",
    "stop": "this service, when the Stop was asked and when the engine answered it",
}

_Status = Finding.Status
#: What a status says a person decided. The others leave the question open.
_RIGHT = frozenset({_Status.REMEDIATING, _Status.RETESTING, _Status.CONTAINED, _Status.CLOSED, _Status.ACCEPTED})


# ------------------------------------------------------------------- the findings


def _decided(finding, changes: list) -> str:
    if finding.status not in _RIGHT and finding.status != _Status.FALSE_POSITIVE:
        return om.UNDECIDED
    last = changes[-1] if changes else None
    if last is None or last.to_status != finding.status:
        return om.NOT_RECORDED
    if last.rule:
        return om.UNDECIDED  # the machine moved it by itself: nobody has decided anything
    if not last.changed_by_ref:
        return om.NOT_RECORDED
    return om.WRONG if finding.status == _Status.FALSE_POSITIVE else om.RIGHT


def _ends(finding, changes: list) -> dict:
    # A finding's status that no row accounts for moved before the rows were kept.
    unwritten = finding.status != _Status.OPEN and not changes
    by_people = [change for change in changes if not change.rule]
    steps = [event.created_at for event in finding.remediation_events.all() if event.from_state]
    acted = [*steps, *(change.changed_at for change in by_people)]
    held = [change.changed_at for change in by_people if change.to_status == _Status.CONTAINED]
    gone = None
    for check in sorted(finding.retest_checks.all(), key=lambda check: (check.collected_at, check.pk)):
        if check.verdict == "closed":
            gone = gone or check.collected_at
        elif check.verdict == "still_open":
            gone = None
    if unwritten and not acted:
        answered: datetime | str | None = om.NOT_RECORDED
    else:
        answered = min(acted, default=None)
    if held:
        contained: datetime | str | None = min(held)
    else:
        contained = om.NOT_RECORDED if finding.status == _Status.CONTAINED and unwritten else None
    return {"answered": answered, "held_back": contained, "not_seen_on_retest": gone}


def _statements(deployment) -> dict[str, FindingBeginning]:
    """The latest statement of each finding of ``deployment``, by the finding's uuid."""
    return {
        row.finding_ref: row for row in FindingBeginning.objects.filter(deployment_id=deployment.pk).order_by("id")}


def _found(deployment, opened: datetime, closed: datetime) -> list[om.Found]:
    rows = list(
        Finding.objects.filter(deployment_id=deployment.pk, first_seen__gte=opened, first_seen__lt=closed)
        .only("pk", "uuid", "fingerprint", "severity", "first_seen", "status", "deployment_id")
        .prefetch_related("status_changes", "remediation_events", "retest_checks")
        .order_by("pk")[: MAX_FINDINGS + 1]
    )
    if len(rows) > MAX_FINDINGS:
        raise RecordRefused(
            "window_too_wide", f"more than {MAX_FINDINGS} findings were first recorded in that window: ask for a shorter one")
    stated = _statements(deployment)
    found = []
    for finding in rows:
        changes = sorted(finding.status_changes.all(), key=lambda change: change.pk)
        said = stated.get(str(finding.uuid))
        found.append(om.Found(
            ref=str(finding.uuid), fingerprint=finding.fingerprint, severity=finding.severity,
            first_seen=finding.first_seen, decided=_decided(finding, changes), ends=_ends(finding, changes),
            began=(said.kind, said.earliest_at, said.latest_at) if said is not None and said.kind else None,
            found_first_by=said.found_first_by if said is not None else None,
        ))
    return found


# ---------------------------------------------------------------------- the scans


def _scans(deployment):
    """The scans of ``deployment``'s engagement that were of its own target: none where it has
    no engagement, and what looked before is then not known."""
    if deployment.engagement_id is None:
        return []
    return deployment.engagement.scans.all()


def _of_this(deployment, scan) -> bool:
    key, _defaults = ingest._deployment_key(scan)
    return key.get("name") == deployment.name


def _looks(deployment, before: datetime) -> list[om.Look]:
    scans = _scans(deployment)
    if not scans:
        return []
    newest = (
        scans.filter(created_at__lt=before, status="completed").select_related("engagement").order_by("-created_at")
    )
    looks = []
    # One at a time: a scan's whole answer is read for what it ran and what it reported. No read is
    # open meanwhile: on SQLite outside WAL, a stop's commit would wait for it.
    for scan in in_whole_batches(newest[:MAX_LOOKS], 1):
        if not _of_this(deployment, scan):
            continue
        answer = scan.engine_response
        findings, reported = ingest._findings_payload(answer)
        checks = ingest._reported_checks(answer)
        coverage = answer.get("coverage") if isinstance(answer, dict) else None
        looks.append(om.Look(
            at=scan.created_at, target=scan.target_url,
            performed=frozenset(str(check) for check in checks.get("performed", ())),
            full=bool(reported and checks and not checks["unreadable"] and coverage.get("complete") is True
                      and not ingest._scan_was_incomplete(scan)),
            reported=frozenset(
                ingest._fingerprint(deployment, ingest._dedup_basis(f, str(f.get("type") or "finding").strip() or "finding"))
                for f in findings
            ),
        ))
    return looks


def _stops(deployment, opened: datetime, closed: datetime) -> list[tuple[datetime, datetime | None]]:
    scans = _scans(deployment)
    if not scans:
        return []
    asked = scans.filter(stop_requested_at__gte=opened, stop_requested_at__lt=closed).defer("engine_response")
    return [
        (scan.stop_requested_at, scan.stop_delivered_at)
        for scan in asked.select_related("engagement") if _of_this(deployment, scan)
    ]


# ----------------------------------------------------------------------- reading


def reading(deployment, *, opened: datetime | None = None, closed: datetime | None = None) -> dict:
    """The three measures of ``deployment`` for the findings first recorded from ``opened`` up
    to, and not at, ``closed``: the last 90 days where neither is named."""
    now = timezone.now()
    closed = closed or now
    opened = opened or closed - DEFAULT_WINDOW
    if not opened < closed or closed - opened > MAX_WINDOW:
        raise RecordRefused("window_refused", f"a window ends after it begins, and is at most {MAX_WINDOW.days} days")
    alarms = _found(deployment, opened, closed)
    latest = PairedRun.objects.filter(deployment_id=deployment.pk).order_by("-id").first()
    return {
        "deployment": str(deployment.uuid),
        "window": {"from": opened, "to": closed}, "read_at": now,
        "time_to_find": om.time_to_find(alarms, _looks(deployment, closed)),
        "time_to_answer": om.time_to_answer(alarms, now),
        "scan_stops_answered": om.stops_answered(_stops(deployment, opened, closed)),
        "wrong_alarms": om.wrong_alarms(alarms),
        # The newest list run on two versions, whenever it was run: null where none was.
        "before_and_after": None if latest is None else served_pairs(latest),
        "clocks": CLOCKS,
    }


# --------------------------------------------------------------- what a person states


def _instant(value: object, what: str) -> datetime:
    try:
        return ri.instant(value, what)
    except ri.InputsRefused as refused:
        raise RecordRefused("malformed", str(refused)) from None


_STATEMENT = frozenset({"finding", "found_first_by", "kind", "earliest_at", "latest_at", "evidence"})


def state_beginning(deployment, body: object, *, by) -> FindingBeginning:
    """Record what ``by`` states of when one finding's weakness began, and who found it first."""
    body = only(body, _STATEMENT, frozenset({"finding", "found_first_by"}), "a statement of a beginning")
    if body["found_first_by"] not in om.FOUND_FIRST_BY:
        raise RecordRefused("malformed", f"found_first_by is one of {', '.join(om.FOUND_FIRST_BY)}")
    named = body["finding"]
    if not isinstance(named, str) or ev.malformed([{"kind": ev.FINDING, "ref": named}]) is not None:
        raise RecordRefused("finding_unknown", "finding is the uuid of a finding of this deployment")
    finding = Finding.objects.filter(deployment_id=deployment.pk, uuid=named).only("first_seen").first()
    if finding is None:
        raise RecordRefused("finding_unknown", "finding is the uuid of a finding of this deployment")
    span = [name for name in ("kind", "earliest_at", "latest_at", "evidence") if name in body]
    kind, earliest, latest, evidence = "", None, None, []
    if span:
        if len(span) != 4:
            raise RecordRefused("field_missing", "a beginning is stated whole: kind, earliest_at, latest_at and evidence")
        kind, evidence = body["kind"], body["evidence"]
        if kind not in om.BEGINNINGS:
            raise RecordRefused("malformed", f"kind is one of {', '.join(om.BEGINNINGS)}")
        earliest, latest = _instant(body["earliest_at"], "earliest_at"), _instant(body["latest_at"], "latest_at")
        if not earliest <= latest <= finding.first_seen:
            raise RecordRefused(
                "beginning_refused", "a beginning is no later than its latest_at, and its latest_at no later than when "
                "the finding was first recorded")
        why = ev.malformed(evidence, (*ev.KINDS, ev.ARTIFACT))
        if why is not None:
            raise RecordRefused("evidence_malformed", why)
        pairs = {pair for pair in ev.pairs_of(evidence) if pair[0] != ev.ARTIFACT}
        if pairs - ev.standing(deployment, pairs):
            raise RecordRefused("evidence_unknown", "a record named as evidence is not one of this deployment that stands now")
    elif body["found_first_by"] == "not_known":
        raise RecordRefused("nothing_stated", "say when it began, or who found it first")
    row = FindingBeginning(
        deployment=deployment, finding_ref=named, kind=kind, earliest_at=earliest, latest_at=latest,
        found_first_by=body["found_first_by"], evidence=evidence, stated_by_ref=person_ref(by.pk))
    with transaction.atomic():
        row.save()
    return row


def served_beginning(row: FindingBeginning) -> dict:
    return {
        "uuid": str(row.uuid), "finding": row.finding_ref, "found_first_by": row.found_first_by, "kind": row.kind or None,
        "earliest_at": row.earliest_at, "latest_at": row.latest_at, "evidence": row.evidence,
        "stated_at": row.stated_at, "stated_by": row.stated_by_ref,
    }


def beginnings_page(deployment, *, offset: int, page_size: int) -> dict:
    rows = FindingBeginning.objects.filter(deployment_id=deployment.pk)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "beginnings": [served_beginning(row) for row in shown], "count": total,
        "returned": len(shown), "truncated": offset + len(shown) < total, "page_size": page_size, "offset": offset,
    }


# ------------------------------------------------------------ one list, two versions

_RESTS_ON = {
    "reported": "reported by an administrator, and signed by nobody",
    "simulated": "run in a lab: not a figure of this deployment",
}


def record_pairs(deployment, body: object, *, by) -> PairedRun:
    """Record one list of cases run on two versions, as ``by`` posted it."""
    body = only(body, frozenset({"inputs"}), frozenset({"inputs"}), "a paired run")
    try:
        inputs = pi.check(body["inputs"])
    except pi.InputsRefused as refused:
        raise RecordRefused("inputs_refused", str(refused)) from None
    if inputs["deployment"] != str(deployment.uuid):
        raise RecordRefused("wrong_deployment", "the run names another deployment")
    digest = oc.evidence_digest_of(inputs)
    if PairedRun.objects.filter(deployment_id=deployment.pk, inputs_digest=digest).exists():
        raise RecordRefused("already_recorded", "this run is recorded already")
    row = PairedRun(
        deployment=deployment, case_set=inputs["case_set"]["name"], inputs=inputs, inputs_digest=digest,
        basis="simulated" if inputs["setting"] == pi.LAB else "reported", recorded_by_ref=person_ref(by.pk))
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "this run was recorded at the same moment") from None
    return row


def served_pairs(row: PairedRun) -> dict:
    """What ``row`` shows, made from its inputs now; ``readable`` false where they are not as
    they were recorded. It states no mode of a gate, so it counts under no agreement
    (:mod:`.agreement_words`)."""
    head = {
        "uuid": str(row.uuid), "case_set": row.case_set, "inputs_digest": row.inputs_digest,
        "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
    }
    try:
        inputs = pi.check(row.inputs)
        whole = oc.evidence_digest_of(inputs) == row.inputs_digest
    except (pi.InputsRefused, TypeError, ValueError):
        whole = False
    if not whole:
        return {**head, "readable": False, "rests_on": "this run cannot be read: it is not as it was recorded"}
    return {
        **head, "gate_mode": "not known", "counts_under_an_agreement": False, "readable": True, "basis": row.basis,
        "rests_on": _RESTS_ON[row.basis], "run": inputs["run"],
        "case_set_version": inputs["case_set"]["version"], "before": inputs["before"], "after": inputs["after"],
        "change": inputs["change"], "other_differences": inputs["other_differences"],
        **om.before_and_after(inputs["cases"]),
    }


def pairs_page(deployment, *, offset: int, page_size: int) -> dict:
    rows = PairedRun.objects.filter(deployment_id=deployment.pk)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "paired_runs": [served_pairs(row) for row in shown], "count": total,
        "returned": len(shown), "truncated": offset + len(shown) < total, "page_size": page_size, "offset": offset,
    }
