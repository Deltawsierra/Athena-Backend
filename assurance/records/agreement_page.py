"""Which agreement a system is tested under, as it is read: the page of one system, the first lines of
a report, an evidence file and a release decision, and the systems that have none.

:func:`now` says which agreement is in force, in the fixed words of :mod:`.agreement_words`, and
whether the gate's mode fits it. The mode is the one the newest run of this system on record states:
nobody asks the gate, and no run states nothing. Where the two differ it says so first and in the same
words to everybody who may read the system, the customer and us, and it changes neither.

A decision, a report and an evidence file read it through :mod:`assurance.tested_under`, which never
raises. No decision is moved by any of this, and no stop reads it.
"""

from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from assurance import observed_outcomes

from . import agreement_words as aw
from . import agreements, runs
from . import run_inputs as ri
from .models import AssessmentAgreement, MeasuredRun

#: The newest runs that are looked at for the mode the gate was in.
MAX_LOOKED_AT = 20


def _newest_mode(deployment, since: datetime | None) -> dict | None:
    """The mode the newest run of this system states, of those made ``since``. A run in a lab, one that
    was corrected and one that cannot be read say nothing of this system's gate."""
    found = MeasuredRun.objects.filter(deployment_id=deployment.pk, window_start__isnull=False)
    if since is not None:
        found = found.filter(window_start__gte=since)
    rows = list(found.order_by("-window_start", "-id")[:MAX_LOOKED_AT])
    if not rows:
        return None
    keyring = observed_outcomes.trusted_keyring()
    corrected = set(MeasuredRun.objects.filter(
        deployment_id=deployment.pk, supersedes__in=[row.inputs_digest for row in rows]).values_list("supersedes", flat=True))
    for row in rows:
        read = runs.reading(row, deployment, keyring)
        if row.inputs_digest in corrected or not read["readable"] or row.inputs["setting"] != ri.DEPLOYMENT:
            continue
        of_run = agreements.of_run([], row.inputs, read)
        if of_run["gate_mode"] != aw.NOT_KNOWN and read["signature"] != "does_not_verify":
            return {"mode": of_run["gate_mode"], "from": of_run["mode_from"], "run": str(row.uuid), "at": row.window_start}
    return None


def now(deployment, history: list[aw.Held], at: datetime) -> dict:
    """What holds for ``deployment`` at ``at``, its first lines, and whether the gate's mode fits."""
    held, why = aw.in_force(history, at), None
    if held is None:
        lines, late = [aw.NONE_LINE, aw.NONE_MEANS], aw.newest_at(history, at)
        why = "none was ever recorded" if not history else (
            "the newest one has ended" if late is not None else "the one on record has not begun")
    elif held.contract is None:
        lines, why = [aw.UNREADABLE_LINE], "it is not as it was recorded"
    elif held.engagement != str(deployment.engagement_id):
        held, lines, why = None, [aw.NONE_LINE, aw.NONE_MEANS], "the one on record is of another engagement than this system stands under now"
    else:
        lines = [aw.LINES[held.contract]]
    contract = None if held is None else held.contract
    gate = _newest_mode(deployment, None if contract is None else held.starts)
    apart = None if contract is None or gate is None else gate["mode"] not in aw.MODES[contract]
    warning = aw.differs(held, gate["mode"], gate["from"]) if apart else None
    return {
        "contract": contract, "version": None if contract is None else held.version,
        "digest": None if contract is None else held.digest, "holds_from": None if contract is None else held.starts,
        "until": None if contract is None else held.until, "none_because": why,
        "differs": apart, "warning": warning, "gate": gate,
        # Whose word the mode is stands with it: in the warning, or in the line that says the mode.
        "lines": [warning, *lines] if warning else [*lines, aw.newest_says(gate and gate["mode"], gate["from"] if gate else aw.NOBODY)],
        "is_no_permission": aw.NO_PERMISSION,
    }


def page(deployment, *, for_admin: bool, offset: int, page_size: int) -> dict:
    """What holds now, and one page of every version, the newest first. ``form`` is what an
    administrator who records one is told."""
    at, rows = timezone.now(), agreements.rows(deployment)
    held = [agreements.held_of(row) for row in rows]
    present = now(deployment, held, at)
    newest = aw.in_force(held, at) if present["contract"] else None
    shown = list(zip(rows, held, strict=True))[offset : offset + page_size]
    return {
        "deployment": str(deployment.uuid), "now": present,
        "versions": [agreements.served(row, one, at, newest) for row, one in shown], "count": len(rows),
        "returned": len(shown), "truncated": offset + len(shown) < len(rows), "page_size": page_size, "offset": offset,
        "form": {"wording": aw.DRAFT, "names": aw.NAMES, "lines": aw.LINES} if for_admin else None,
    }


def present(deployment) -> dict:
    """:func:`now`, at this moment."""
    return now(deployment, agreements.history(deployment), timezone.now())


def lines_at(deployment, when: datetime) -> list[str]:
    """The first lines of a report on a test made at ``when``, of a system that may not be on record."""
    held = None if deployment is None else aw.in_force(agreements.history(deployment), when)
    if held is None:
        return [aw.NONE_THEN_LINE]
    return [aw.UNREADABLE_LINE if held.contract is None else aw.LINES[held.contract], aw.MODE_NOT_SAID]


# ------------------------------------------------------------------- systems without one


def without_one(*, offset: int, page_size: int) -> dict:
    """The systems that have no agreement in force, by their number, a page of systems at a time, and
    those of the page whose gate and agreement differ. For an administrator: it is over every customer."""
    from assurance.models import Deployment

    systems = Deployment.objects.select_related("engagement").order_by("id")
    total, at = systems.count(), timezone.now()
    looked = list(systems[offset : offset + page_size])
    versions_of: dict[int, list[aw.Held]] = {}
    for row in AssessmentAgreement.objects.filter(deployment_id__in=[one.pk for one in looked]).select_related(
        "deployment").order_by("-version"):
        versions_of.setdefault(row.deployment_id, []).append(agreements.held_of(row))
    none, apart = [], []
    for one in looked:
        present = now(one, versions_of.get(one.pk, []), at)
        said = {"deployment": str(one.uuid), "name": one.name,
                "engagement": None if one.engagement is None else {
                    "ref": str(one.engagement_id), "name": one.engagement.name, "status": one.engagement.status},
                "gate": present["gate"]}
        if present["contract"] is None:
            none.append({**said, "because": present["none_because"]})
        elif present["differs"]:
            apart.append({**said, "contract": present["contract"], "warning": present["warning"]})
    return {
        "without_an_agreement": none, "gate_and_agreement_differ": apart, "systems": total, "looked_at": len(looked),
        "truncated": offset + len(looked) < total, "page_size": page_size, "offset": offset,
    }
