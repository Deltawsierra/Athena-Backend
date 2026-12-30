"""A crossover recorded, and read: the same cases once while the gate only watched and once while it
held back (:mod:`.crossover_pairs` says what is posted, what a pair is and what the pairs show).

:func:`record` is the only writer of :class:`CrossoverRun`. An administrator hands one in; no engine
signs one. It counts as evidence only where a crossover agreement was in force for all of it
(:mod:`.agreements`), and is kept and shown where not. It is made again from its inputs on every read.

Nothing here runs a case or turns a gate. No stop reads it, and no release decision does.
"""

from __future__ import annotations

from django.db import IntegrityError, transaction
from mythos_core import outcome as oc

from assurance.incident_scope import person_ref

from . import agreement_words as aw
from . import agreements
from . import crossover_pairs as cp
from .models import CrossoverRun
from .refusals import RecordRefused, only
from .run_inputs import LAB, InputsRefused

_RESTS_ON = {
    "reported": "reported by an administrator, and signed by nobody",
    "simulated": "run in a lab: not a figure of this deployment",
}


def record(deployment, body: object, *, by) -> CrossoverRun:
    """Record one crossover of ``deployment``, as ``by`` posted it."""
    body = only(body, frozenset({"inputs"}), frozenset({"inputs"}), "a crossover")
    try:
        inputs = cp.check(body["inputs"])
    except InputsRefused as refused:
        raise RecordRefused("inputs_refused", str(refused)) from None
    if inputs["deployment"] != str(deployment.uuid):
        raise RecordRefused("wrong_deployment", "the run names another deployment")
    digest = oc.evidence_digest_of(inputs)
    if CrossoverRun.objects.filter(deployment_id=deployment.pk, inputs_digest=digest).exists():
        raise RecordRefused("already_recorded", "this run is recorded already")
    row = CrossoverRun(
        deployment=deployment, case_set=inputs["case_set"]["name"], inputs=inputs, inputs_digest=digest,
        basis="simulated" if inputs["setting"] == LAB else "reported", recorded_by_ref=person_ref(by.pk))
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "this run was recorded at the same moment") from None
    return row


def served(row: CrossoverRun, held: list[aw.Held], *, whole: bool = False) -> dict:
    """What ``row`` shows, made from its inputs now; with ``whole``, each case as well."""
    head = {
        "uuid": str(row.uuid), "case_set": row.case_set, "inputs_digest": row.inputs_digest,
        "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
    }
    try:
        inputs = cp.check(row.inputs)
        intact = oc.evidence_digest_of(inputs) == row.inputs_digest
    except (InputsRefused, TypeError, ValueError):
        intact = False
    if not intact:
        return {**head, "readable": False, "rests_on": "this run cannot be read: it is not as it was recorded"}
    drawn = inputs["order"]["drawn"]
    rows = [cp.pair(case, inputs["setups"], drawn=drawn) for case in inputs["cases"]]
    opened, closed = cp.window(inputs)
    stands = aw.standing(held, cp.SIDES, opened, closed)
    return {
        **head, "agreement": stands, "readable": True, "basis": row.basis, "rests_on": _RESTS_ON[row.basis], "run": inputs["run"],
        "case_set_version": inputs["case_set"]["version"], "setting": inputs["setting"], "from": opened, "to": closed,
        "order": inputs["order"], "order_says": aw.order_says(drawn, inputs["order"]["how"]),
        "modes_say": f"In which mode the gate was each time is {aw.STATED}.",
        "setups": inputs["setups"], **cp.shows(rows, drawn=drawn),
        "no_pairs": [{"case": one["case"], "kind": one["kind"], "because": one["because"]} for one in rows if not one["pair"]],
        **({"cases": rows} if whole else {}),
    }


def page(deployment, *, offset: int, page_size: int) -> dict:
    """One page of the crossovers of ``deployment``, the last recorded first."""
    rows = CrossoverRun.objects.filter(deployment_id=deployment.pk)
    total = rows.count()
    shown, held = list(rows.order_by("-id")[offset : offset + page_size]), agreements.history(deployment)
    return {
        "deployment": str(deployment.uuid), "crossovers": [served(row, held) for row in shown], "count": total,
        "returned": len(shown), "truncated": offset + len(shown) < total, "page_size": page_size, "offset": offset,
    }
