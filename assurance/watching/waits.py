"""What of a deployment waits for a person, worked out at each reading and kept nowhere.

One answer for each deployment: ``yes`` with its reasons, ``nothing_found``, or ``not_known``. A reason is
a word of :data:`REASONS`, how many there are, and where a person goes. **What could not be read is named in
``not_read``, and then the answer is never "nothing".** What this does not look at is said with every
answer (:data:`NOT_LOOKED_AT`): a wait there is seen on its own page only.

A repeat test is named because nothing in this service starts one: a person does.

Reads only. It holds nothing back, and nothing here ends a pause or gives a yes."""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable, Iterable

from django.db import DatabaseError
from django.db.models import Count, Exists, OuterRef

from assurance.models import (
    RESOLVED_FINDING_STATUSES,
    AssuranceClaim,
    Deployment,
    Finding,
    LegalStatus,
    RetestRequirement,
)
from assurance.records.models import RepairPlan, RepairPlanAct

YES, NOTHING_FOUND, NOT_KNOWN = "yes", "nothing_found", "not_known"

#: Each reason: what it says, and the page a person goes to.
REASONS: dict[str, tuple[str, str]] = {
    "paused": ("It is paused. Only an administrator ends the pause.", "decision"),
    "repair_asked": ("Findings are open that have to be repaired or decided on.", "findings"),
    "evidence_asked": ("More evidence is asked for before a recommendation can be given.", "findings"),
    "assessment_incomplete": ("Parts of it were never assessed. A person has to have them looked at.", "coverage"),
    "not_assessed": ("It was never assessed. A person starts the first assessment.", "scans"),
    "repair_plan_needs_a_yes": ("The plan of a repair waits for an administrator's yes.", "repair_plans"),
    "legal_review_open": ("A legal obligation changed, and a person has to say whether it matters here.", "legal_obligations"),
    "repeat_test_to_start": ("A repeat test is owed. A person has to start it.", "retests"),
}
#: The reason that a state is by itself.
_STATES = {
    Deployment.Decision.PAUSED: "paused",
    Deployment.Decision.NEEDS_REMEDIATION: "repair_asked",
    Deployment.Decision.NOT_RECOMMENDED: "repair_asked",
    Deployment.Decision.NEEDS_MORE_EVIDENCE: "evidence_asked",
    Deployment.Decision.AUDIT_INCOMPLETE: "assessment_incomplete",
    None: "not_assessed",
}
NOT_LOOKED_AT = (
    "handovers from and to the other side",
    "approvals of figures of money",
    "orders of the emergency stop, which are not of one deployment",
    "tickets in a system outside this one",
)
SAYS = "nothing_found means: nothing was found in the places looked at. It is no word on the places named here."


def _plans(deployments: Iterable[int]) -> dict[int, int]:
    """The newest version of each plan that nobody said yes to, of findings that are not settled."""
    later = RepairPlan.objects.filter(
        deployment_id=OuterRef("deployment_id"), finding_ref=OuterRef("finding_ref"), version__gt=OuterRef("version"))
    agreed = RepairPlanAct.objects.filter(plan_id=OuterRef("pk"), act="approve")
    waiting = RepairPlan.objects.filter(deployment_id__in=deployments).exclude(Exists(later)).exclude(Exists(agreed))
    of = dict(waiting.order_by().values_list("finding_ref", "deployment_id"))
    live = Finding.objects.filter(deployment_id__in=deployments, uuid__in=list(of)).exclude(status__in=RESOLVED_FINDING_STATUSES)
    counts: dict[int, int] = defaultdict(int)
    for number in live.values_list("uuid", flat=True):
        counts[of[str(number)]] += 1
    return counts


def _legal(deployments: Iterable[int]) -> dict[int, int]:
    return _counted(
        AssuranceClaim.objects.filter(deployment_id__in=deployments, legal_status=LegalStatus.REVIEW_PENDING)
        .current().exclude(status=AssuranceClaim.ClaimStatus.REVOKED))


def _retests(deployments: Iterable[int]) -> dict[int, int]:
    return _counted(RetestRequirement.objects.filter(deployment_id__in=deployments, resolved_at__isnull=True))


def _counted(rows) -> dict[int, int]:
    return dict(rows.order_by().values("deployment_id").annotate(n=Count("pk")).values_list("deployment_id", "n"))


_LOOKS: tuple[tuple[str, Callable[[Iterable[int]], dict[int, int]]], ...] = (
    ("repair_plan_needs_a_yes", _plans),
    ("legal_review_open", _legal),
    ("repeat_test_to_start", _retests),
)


def of(states: dict[int, tuple[bool, str | None]]) -> dict[int, dict]:
    """What waits, for each deployment of ``states``: whether its state could be read, and the state."""
    counts: dict[str, dict[int, int] | None] = {}
    for reason, look in _LOOKS:
        try:
            counts[reason] = look(list(states))
        except DatabaseError:
            logging.getLogger(__name__).exception("%s could not be read", reason)
            counts[reason] = None
    return {pk: _one(pk, known, state, counts) for pk, (known, state) in states.items()}


def _one(pk: int, known: bool, state: str | None, counts: dict[str, dict[int, int] | None]) -> dict:
    found = [(_STATES[state], None)] if known and state in _STATES else []
    found += [(reason, counted[pk]) for reason, counted in counts.items() if counted and counted.get(pk)]
    not_read = ([] if known else ["state"]) + [reason for reason, counted in counts.items() if counted is None]
    return {
        "answer": YES if found else NOT_KNOWN if not_read else NOTHING_FOUND,
        "reasons": [
            {"reason": reason, "says": REASONS[reason][0], "count": count, "go_to": REASONS[reason][1]} for reason, count in found
        ],
        "not_read": not_read,
    }
