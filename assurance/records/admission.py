"""Whether a piece of evidence is fresh and about this very act.

The rule is Mythos-Core's (``mythos_core.witness_admission.admit``) and none of it is repeated
here. A piece of evidence is held to four things: which act it is about, which state of its object
it saw, when it was observed, and whether it came out of a cache. It comes to ``admitted``,
``historical_only`` (true once, and it says nothing of now) or ``refused``. Only an admitted one
carries a new act. Yesterday's right answer stays in the record and signs nothing off today.

It is used where a word of a person puts something back to work, or says that something was put
right: the last four stages of an incident in our own products (:mod:`.own_incidents`), and remote
control being trusted again (:mod:`.recoveries`).

**What it does not show.** Not that the evidence is right, or who made it. ``from_cache`` is the
word of whoever posted it. Of a record of this service the moment is the one it was recorded at,
which may be later than the one it was seen at.

No stop, pause, revoke or withdrawal asks for evidence, and none reads this.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from .refusals import RecordRefused

#: The longest a piece of evidence carries a new act, in the core's own form.
LONGEST_AGE = {"value": 24, "unit": "h"}
FIELDS = ("operation", "generation", "observed_at", "from_cache")


def spelled(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def held_to(witness: dict, *, operation: str, generation: int, now: datetime) -> dict:
    """What ``witness`` comes to for ``operation``, with every reason in words."""
    from mythos_core import witness_admission as wa

    came = wa.admit(witness, operation, generation, spelled(now), LONGEST_AGE)
    return {"answer": came.answer, "reasons": list(came.reasons), "said": [wa.REASONS[one] for one in came.reasons]}


def carries(judged: Iterable[dict], what: str, *, or_else: bool = False) -> None:
    """Refuse ``what`` unless one of ``judged`` is admitted and none is refused. ``or_else`` is
    whether something this service cannot look at carries it too."""
    from mythos_core import witness_admission as wa

    judged = list(judged)
    wrong = [one for one in judged if one["answer"] == wa.REFUSED]
    if not wrong and (or_else or any(one["answer"] == wa.ADMITTED for one in judged)):
        return
    said = "; ".join(dict.fromkeys(reason for one in (wrong or judged) for reason in one["said"]))
    raise RecordRefused(
        "evidence_not_admitted", f"{what} needs evidence that is fresh and about this very act: {said or 'none was given'}")


def of_incident(deployment, finding, named: Iterable[dict], now: datetime) -> list[dict]:
    """What each record of this service in ``named`` comes to for the incident ``finding``. The
    state it saw is the incident's scope as it stood when the record was made. A record that says
    nothing of which incident it is about is refused, whatever else it shows."""
    from assurance.models import Evidence, IncidentScopeRevision

    named = list(named)
    declared = sorted(IncidentScopeRevision.objects.filter(finding=finding).values_list("declared_at", flat=True))
    pieces = {
        str(ref): (str(of), at) for ref, of, at in Evidence.objects.filter(
            finding__deployment_id=deployment.pk, uuid__in=[one["ref"] for one in named if one["kind"] == "evidence"],
        ).values_list("uuid", "finding__uuid", "created_at")}
    judged = []
    for one in named:
        of, at = pieces.get(one["ref"], (None, None))
        if one["kind"] == "finding":
            of, at = one["ref"], finding.created_at if one["ref"] == str(finding.uuid) else None
        witness = {
            "operation": None if of is None else f"incident:{of}",
            "generation": None if at is None else sum(1 for moment in declared if moment <= at),
            "observed_at": None if at is None else spelled(at),
            "from_cache": False,  # read from the row itself, here and now
        }
        judged.append({"kind": one["kind"], "ref": one["ref"], **held_to(
            witness, operation=f"incident:{finding.uuid}", generation=len(declared), now=now)})
    return judged
