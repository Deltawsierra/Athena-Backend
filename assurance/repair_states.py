"""A finding's repair, read per property, and the retest and control it stands on (item 49).

A finding's ``status`` is its security disposition and its ``remediation_state`` the
human process of fixing it; neither says whether a repair was shown to work. This module
says that, in six states, from what is on record:

- ``open``                           -- no repair is on record;
- ``contained``                      -- a compensating control limits the attack; the
  defect is still there. A compensating control is recorded apart from a root fix and
  never reads as one, whatever its retest showed;
- ``repaired_pending_verification``  -- a root fix is said to be in, and no retest has
  shown both halves of the rule below. An ``inconclusive`` retest leaves it here: an
  inconclusive retest is its own result and never closes anything;
- ``verified_within_scope``          -- a root fix whose attack retest FAILED (the attack
  no longer works) AND whose legitimate-work control SUCCEEDED (ordinary work still
  does), on that property, and the finding has not been seen since;
- ``invalidated``                    -- a verification that no longer stands: the finding
  was observed after it, or its disposition is ``invalidated``;
- ``incomplete``                     -- the attack still works, or it fails but the
  legitimate-work control is missing or failed: a repair that breaks ordinary work, or
  that nobody showed leaves it working, is not verified.

**One closure per property.** A finding's repair is recorded per property
(:class:`~assurance.models.RepairVerification`, append-only; the latest row of each
property is the one read). The finding reads ``verified_within_scope`` only when every
property ever recorded for it reads so (or is ``not_applicable``); one that does not holds
the finding at the least advanced state among them. A finding with two properties is
closed twice or not closed.

**"Not applicable" needs a reason.** A property recorded ``not_applicable`` names why
(refused blank); it is no repair and no verification, and closes only that property.

**Old states map; history rows are never rewritten.** A finding with no verification on
record reads a state mapped from what it has always recorded (:func:`mapped_state`):
its disposition, its remediation and the closure gate's own verdict
(:func:`assurance.retest_closure.closure_standing`). The gate's ``verified_closed`` holds
a replay whose original effect and every variant are gone (the attack fails) and whose
legitimate use and every preserved behaviour of the current repair contract are
``retained`` (the control succeeds), so it maps to ``verified_within_scope``; nothing
else does.

**The engine's retest checks** (:class:`~assurance.models.RetestCheck`) carry no
legitimate-work control, so none verifies anything. Each is served as it is, an
``inconclusive`` one as ``inconclusive``; a ``still_open`` check collected after the
record a state stands on can only lower it, to ``incomplete``.

Every read is pure and writes nothing. Nothing here is a stop, holds one back, or is read
by one.
"""

from __future__ import annotations

import re

#: The six repair states, least advanced first, and ``not_applicable`` beside them.
OPEN = "open"
CONTAINED = "contained"
REPAIRED_PENDING_VERIFICATION = "repaired_pending_verification"
VERIFIED_WITHIN_SCOPE = "verified_within_scope"
INVALIDATED = "invalidated"
INCOMPLETE = "incomplete"
NOT_APPLICABLE = "not_applicable"
REPAIR_STATES = (OPEN, CONTAINED, REPAIRED_PENDING_VERIFICATION, VERIFIED_WITHIN_SCOPE, INVALIDATED, INCOMPLETE)

#: What a row records. ``kind``: a root fix, a compensating control, or not applicable.
ROOT_FIX = "root_fix"
COMPENSATING_CONTROL = "compensating_control"
KINDS = (ROOT_FIX, COMPENSATING_CONTROL, NOT_APPLICABLE)
#: The attack's retest: it ``failed`` (the attack no longer works), it ``succeeded`` (it
#: still does), ``inconclusive``, or ``not_run``.
ATTACK_FAILED = "failed"
ATTACK_SUCCEEDED = "succeeded"
INCONCLUSIVE = "inconclusive"
NOT_RUN = "not_run"
ATTACK_RESULTS = (ATTACK_FAILED, ATTACK_SUCCEEDED, INCONCLUSIVE, NOT_RUN)
#: The legitimate-work control: ordinary work ``succeeded`` or ``failed``, or no control
#: was run (``missing``).
CONTROL_SUCCEEDED = "succeeded"
CONTROL_FAILED = "failed"
CONTROL_MISSING = "missing"
CONTROL_RESULTS = (CONTROL_SUCCEEDED, CONTROL_FAILED, CONTROL_MISSING)

#: A property is a name: lower-case letters, digits and ``._:-``, at most 128.
PROPERTY = re.compile(r"[a-z0-9][a-z0-9._:-]{0,127}")
MAX_REASON = 2000
_REASON_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class VerificationRefused(ValueError):
    """A repair verification that cannot be recorded. ``errors`` maps each field to why."""

    def __init__(self, errors: dict):
        self.errors = dict(errors)
        super().__init__("; ".join(f"{k}: {v}" for k, v in self.errors.items()))


class VerificationIsAppendOnly(ValueError):
    """An edit or a delete of a recorded verification. A change is a new row."""


def validate(*, property_name, kind, attack_retest, legitimate_control, reason) -> None:
    """Refuse a row that is not a verification, naming every field that is wrong."""
    errors = {}
    if not isinstance(property_name, str) or not PROPERTY.fullmatch(property_name):
        errors["property"] = "a name: lower-case letters, digits and ._:- , at most 128"
    if kind not in KINDS:
        errors["kind"] = f"one of {', '.join(KINDS)}"
    if attack_retest not in ATTACK_RESULTS:
        errors["attack_retest"] = f"one of {', '.join(ATTACK_RESULTS)}"
    if legitimate_control not in CONTROL_RESULTS:
        errors["legitimate_control"] = f"one of {', '.join(CONTROL_RESULTS)}"
    if not isinstance(reason, str) or len(reason) > MAX_REASON or _REASON_CONTROL.search(reason):
        errors["reason"] = f"text of at most {MAX_REASON} characters"
    elif kind == NOT_APPLICABLE and not reason.strip():
        errors["reason"] = "not applicable needs a recorded reason"
    if kind == NOT_APPLICABLE and (attack_retest != NOT_RUN or legitimate_control != CONTROL_MISSING):
        errors["kind"] = "not applicable records no retest and no control: nothing was repaired"
    if errors:
        raise VerificationRefused(errors)


# ------------------------------------------------------------------ recording


def record_verification(
    finding, *, property_name, kind, attack_retest=NOT_RUN, legitimate_control=CONTROL_MISSING, reason="", by=None,
    now=None,
):
    """Record one property of ``finding``'s repair, by ``by``, as a new row. Refused with
    :class:`VerificationRefused` naming every field that is wrong; nothing recorded then.
    A later row of the same property is read in its place; the earlier stays."""
    from django.utils import timezone

    from .models import RepairVerification

    return RepairVerification.objects.create(
        finding=finding, property=property_name, kind=kind, attack_retest=attack_retest,
        legitimate_control=legitimate_control, reason=reason, recorded_by=by, recorded_at=now or timezone.now(),
    )


# ------------------------------------------------------------------ the reads

#: Least advanced first: what a finding with several properties reads is the first of
#: these any of its properties reads. A failure on record comes before a property nobody
#: has repaired; a verification comes last.
_ORDER = (INVALIDATED, INCOMPLETE, OPEN, CONTAINED, REPAIRED_PENDING_VERIFICATION, VERIFIED_WITHIN_SCOPE)

#: What each engine retest verdict (``RetestCheck.verdict``) says of the attack. None of
#: them carries a legitimate-work control, so none verifies a repair.
_RETEST_RESULTS = {"closed": "attack_not_reproduced", "still_open": "attack_reproduced", "inconclusive": INCONCLUSIVE}


def _latest(rows, key):
    return max(rows, key=key) if rows else None


def _rows_of(finding) -> list:
    """The finding's verification rows: the prefetched ones when the view prefetched them,
    else one query. Never a write."""
    if finding.pk is None:
        return []
    return list(finding.repair_verifications.all())


def property_state(row, *, last_seen) -> str:
    """One property's state from its latest ``row``, the finding last observed at
    ``last_seen``. Pure.

    A root fix is ``verified_within_scope`` only when its attack retest failed AND its
    legitimate-work control succeeded; with the attack failing and the control missing or
    failed, or the attack still working, it is ``incomplete``; untested or
    ``inconclusive``, it is ``repaired_pending_verification``. Observed after it was
    recorded, a verification is ``invalidated`` and a pending fix ``incomplete``. A
    compensating control is ``contained`` -- never a root fix -- unless its attack still
    works (``incomplete``)."""
    seen_since = last_seen is not None and last_seen > row.recorded_at
    if row.kind == NOT_APPLICABLE:
        return NOT_APPLICABLE
    if row.kind == COMPENSATING_CONTROL:
        return INCOMPLETE if row.attack_retest == ATTACK_SUCCEEDED else CONTAINED
    if row.kind != ROOT_FIX:
        return OPEN  # unreadable is never a repair
    if row.attack_retest == ATTACK_SUCCEEDED:
        return INCOMPLETE
    if row.attack_retest == ATTACK_FAILED:
        if row.legitimate_control != CONTROL_SUCCEEDED:
            return INCOMPLETE
        return INVALIDATED if seen_since else VERIFIED_WITHIN_SCOPE
    return INCOMPLETE if seen_since else REPAIRED_PENDING_VERIFICATION


def mapped_state(finding, closure=None) -> str:
    """The state of a finding with no verification on record, mapped from what it has
    always recorded; ``closure`` is :func:`assurance.retest_closure.closure_standing` of
    it when the caller has it. Never rewrites anything. Pure but for that read.

    ===================================================  ===================================
    recorded                                             reads
    ===================================================  ===================================
    status ``invalidated``                               ``invalidated``
    status ``contained``                                 ``contained``
    ``closed``, the gate's ``verified_closed``           ``verified_within_scope``
    ``closed``, its retest seen past (observed since)    ``invalidated``
    ``closed``, its replay ``cosmetic``, ``partial`` or  ``incomplete``
    ``utility_breaking``
    ``closed`` otherwise (no retest, or none that        ``repaired_pending_verification``
    carries it: ``inconclusive``, not proven)
    status ``retesting``, or remediation ``resolved``    ``repaired_pending_verification``
    every other (open, triaged, remediating, accepted,   ``open``
    false positive)
    ===================================================  ===================================
    """
    from . import retest_closure as rc
    from .models import Finding

    status = finding.status
    if status == Finding.Status.INVALIDATED:
        return INVALIDATED
    if status == Finding.Status.CONTAINED:
        return CONTAINED
    if status == Finding.Status.CLOSED:
        closure = rc.closure_standing(finding) if closure is None else closure
        if closure["standing"] == rc.VERIFIED_CLOSED:
            return VERIFIED_WITHIN_SCOPE
        record = rc._served_latest(finding)
        if record is not None and finding.last_seen is not None and record.created_at < finding.last_seen:
            return INVALIDATED
        if record is not None and record.document is not None:
            result, _ = rc.classify(record.document)
            if result in (rc.RESULT_COSMETIC, rc.RESULT_PARTIAL, rc.RESULT_UTILITY_BREAKING):
                return INCOMPLETE
        return REPAIRED_PENDING_VERIFICATION
    if status == Finding.Status.RETESTING:
        return REPAIRED_PENDING_VERIFICATION
    if status in (Finding.Status.OPEN, Finding.Status.TRIAGED, Finding.Status.REMEDIATING) and (
        finding.remediation_state == Finding.RemediationState.RESOLVED
    ):
        return REPAIRED_PENDING_VERIFICATION
    return OPEN


def _retest(check) -> dict | None:
    if check is None:
        return None
    return {
        "engine_run_id": check.engine_run_id,
        "verdict": check.verdict,
        # What it says of the attack, ``inconclusive`` as its own result; ``unknown`` for
        # a verdict this backend does not know. It never closes anything.
        "result": _RETEST_RESULTS.get(check.verdict, "unknown") if check.verdict_known else "unknown",
        "closes": False,
        "collected_at": check.collected_at.isoformat(),
    }


def repair_of(finding, closure=None) -> dict:
    """What ``finding``'s repair stands on, as a reader is served it (the finding's
    ``repair``, an additive field): its ``state``, what that state rests on (``basis``:
    ``verifications``, ``mapped`` or ``disposition``), every property's latest record
    and state, and the engine's latest retest check. ``closure`` is the closure gate's
    standing when the caller has it. Pure reads; never writes."""
    from .models import Finding

    rows = _rows_of(finding)
    latest: dict = {}
    for row in rows:
        held = latest.get(row.property)
        if held is None or (row.recorded_at, row.pk) > (held.recorded_at, held.pk):
            latest[row.property] = row
    properties = [
        {
            "property": name,
            "state": property_state(row, last_seen=finding.last_seen),
            "kind": row.kind,
            "compensating_control": row.kind == COMPENSATING_CONTROL,
            "attack_retest": row.attack_retest,
            "legitimate_control": row.legitimate_control,
            "reason": row.reason if row.kind == NOT_APPLICABLE else None,
            "recorded_by": row.recorded_by.username if row.recorded_by_id else None,
            "recorded_at": row.recorded_at.isoformat(),
            "ref": str(row.uuid),
        }
        for name, row in sorted(latest.items())
    ]
    checks = list(finding.retest_checks.all()) if finding.pk is not None else []
    check = _latest(checks, key=lambda c: (c.collected_at, c.pk))
    if finding.status == Finding.Status.INVALIDATED:
        state, basis, since = INVALIDATED, "disposition", None
    elif properties:
        states = [p["state"] for p in properties if p["state"] != NOT_APPLICABLE]
        state = next((one for one in _ORDER if one in states), NOT_APPLICABLE)
        basis, since = "verifications", max(row.recorded_at for row in latest.values())
    else:
        state, basis = mapped_state(finding, closure), "mapped"
        from . import retest_closure as rc

        record = rc._served_latest(finding)
        since = None if record is None else record.created_at
    # The engine reproduced the attack since what the state stands on (or when that is not
    # known): a repair it reproduces is not one. A check only ever lowers a state.
    if (
        check is not None and check.verdict == "still_open" and state not in (OPEN, INVALIDATED, INCOMPLETE)
        and (since is None or check.collected_at > since)
    ):
        state = INCOMPLETE
    return {
        "state": state,
        "basis": basis,
        "verified": state == VERIFIED_WITHIN_SCOPE,
        "properties": properties,
        "retest": _retest(check),
    }
