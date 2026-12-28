"""Eight gates a recovery passes from incident to service, read off its record.

Recovery practice takes an incident through eight gates in order: authority, preservation,
scope, explanation, repair plan, validation, execution, restoration. A person who reads a
recovery asks which of them it has passed. This module answers from what the recovery
record (:mod:`assurance.recovery_record`) and the incident's scope
(:mod:`assurance.incident_scope`) already hold, and for the three gates no record can judge
from the word a named person recorded. Nothing is stored here, and no state moves for a gate:
it lifts nothing and holds nothing back.

======  ==============  =====================================================================
Gate    Name            Read from
======  ==============  =====================================================================
1       authority       the word a named person recorded on it (:mod:`assurance.records.recoveries`)
2       preservation    the same
3       scope           the incident's current scope, and the last step's coverage manifest
4       explanation     the same
5       repair_plan     the last step's repair contract (``repair_agreed``)
6       validation      the last step's closure evidence (``repair_tested``)
7       execution       the last step's permits and the receipts that read them back
                        (``effect_read_back``, ``effect_not_applied``)
8       restoration     how the last step reads now: its state, its gaps, its acceptance
======  ==============  =====================================================================

**A reading** is ``met``, ``not_met`` or ``not_recorded``. ``not_recorded`` is said where
there is nothing on record to judge by; it is never a pass, and never says that the work
was not done. Every gate says ``why``, the ``condition`` it was judged by, the
``witnesses`` it was judged on, and what is ``open``, named.

**The condition is only what the records can show**, which can be less than the practice
asks. A repair contract says what the repair must remove and keep; that inputs to a
rebuild were known to be good is on no record here, so gate 5 does not say it.

**A witness nobody vouches for is not one.** Each is held to the recovery record's own rule
(:func:`assurance.recovery_record.support_of`), so a step from before vouchers were
recorded meets none of the gates its witnesses would.

**Gate 3 is about plain sight, not about completeness.** It is met when the scope is
declared and a manifest says what was looked at; every part that was not, and every item in
scope that nothing the step links names, is listed under ``open``. A gap holds a recovered
state back in the recovery record, not here.

The gates are read off the LAST step, as that step linked its records, at the reader's
instant for what ends (an acceptance) or moves (the scope). A contract, a retest or a
receipt recorded since moves a gate once a step links it.

Pure, and on no stop path: only the two recovery reads load this module.
"""

from __future__ import annotations

from mythos_core import scope as core_scope
from mythos_core import status as st

from . import incident_scope
from . import recovery_record as rr

MET, NOT_MET, NOT_RECORDED = "met", "not_met", "not_recorded"

#: The gates in order: each one's name and the condition it is judged by here.
GATES = (
    ("authority", "who may act on the incident, and what stops them, is on record"),
    ("preservation", "what was preserved of the originals, and each exception, is on record"),
    ("scope", "a scope is declared, and what was not examined of it is named"),
    ("explanation", "what is established and what is still a hypothesis are on record apart"),
    ("repair_plan", "a repair is agreed: the effect it must remove and the behaviours it must keep"),
    ("validation", "a retest stands that the closure gate would close on"),
    ("execution", "every permitted action is read back as applied, and none as failed"),
    ("restoration", "the owner has accepted the recovery with no gap left, or the service is restored with its "
                    "restrictions named and no gap left"),
)
#: What is missing where nobody recorded a word on a gate that only a person's word can meet.
_HELD_NOWHERE = {
    "authority": "no record here holds who has response authority or the stop conditions they set",
    "preservation": "no record here holds what was preserved of the originals, or what could not be",
    "explanation": "no record here holds the explanation of the incident, its facts apart from its hypotheses",
}
_NO_STEP = "no step of this recovery is on record"


def _reading(reading: str, why: str, witnesses=(), still_open=()) -> dict:
    return {
        "reading": reading,
        "why": why,
        "witnesses": [{"kind": kind, "ref": ref} for kind, ref in witnesses],
        "open": list(dict.fromkeys(still_open)),
    }


def _vouched(row, previous, condition: str) -> tuple[list, list]:
    """``(witnesses, gaps)`` of ``condition`` on ``row``: each ``(kind, ref)`` its links hold
    that somebody vouches for, by the record's own rule, and the gap each other one leaves."""
    held = rr._facts(row.links, "")[condition]
    if not isinstance(row.support, list):
        return [], [rr._support_gap(condition, kind, ref) for kind, ref in held]
    conditions = [{"condition": condition, "witness": {"kind": kind, "ref": ref}} for kind, ref in held]
    support, gaps = rr.support_of(
        conditions, row.links, None, recorded_by=row.recorded_by_ref or "", recorded_at=row.recorded_at, previous=previous
    )
    return [(entry["kind"], entry["ref"]) for entry in support], gaps


def _scope(finding, row, revisions) -> dict:
    declared = [("scope_revision", str(incident_scope.current_of(revisions)))] if revisions else []
    if not declared:
        return _reading(NOT_RECORDED, "no scope is declared for the incident", still_open=[core_scope.NOT_DECLARED])
    if row is None:
        return _reading(NOT_RECORDED, f"a scope is declared, and {_NO_STEP}: nothing says what was examined", declared)
    items = incident_scope.since(revisions)
    if items is None:
        return _reading(NOT_MET, "the declared scope cannot be read", declared, [core_scope.UNREADABLE])
    manifest = rr.manifest_of(finding, row.coverage)
    holds = rr._coverage_holds(manifest)[0]
    unexamined = [*holds, *rr.unexamined(row.links, manifest, revisions)]
    if not manifest.sources:
        return _reading(
            NOT_MET, "the last step names nothing that had to be looked at, so what was not examined is not known",
            declared, unexamined,
        )
    if not row.links.get("coverage_recorded_by"):
        return _reading(NOT_MET, "nobody is on record as having stated what was examined", declared, unexamined)
    why = f"what was not examined is named: {len(unexamined)}" if unexamined else "nothing in scope was left unexamined"
    return _reading(MET, why, [*declared, ("coverage", manifest.scope)], unexamined)


def _repair_plan(row, previous) -> dict:
    if row.links["repair_contract"] is None:
        return _reading(NOT_RECORDED, "no repair contract is linked by the last step")
    witnesses, gaps = _vouched(row, previous, rr.REPAIR_AGREED)
    if gaps:
        return _reading(NOT_MET, "nobody is on record as vouching for the repair contract", (), gaps)
    return _reading(MET, f"version {row.links['repair_contract']['version']} of the repair contract is agreed", witnesses)


def _validation(row, previous) -> dict:
    closure = row.links["closure_evidence"]
    if closure is None:
        return _reading(NOT_RECORDED, "no retest is linked by the last step")
    if not closure["carries_closure"]:
        return _reading(
            NOT_MET, "the retest on record is not one the closure gate would close on",
            still_open=[f"closure_evidence:{closure['uuid']}"],
        )
    witnesses, gaps = _vouched(row, previous, rr.REPAIR_TESTED)
    if gaps:
        return _reading(NOT_MET, "nobody is on record as vouching for the retest", (), gaps)
    return _reading(MET, "the retest on record is one the closure gate would close on", witnesses)


def _execution(row, previous) -> dict:
    permits, receipts = row.links["permits"], row.links["receipts"]
    if not permits:
        return _reading(NOT_RECORDED, "no permitted action is linked by the last step")
    failed = [f"{rr.EFFECT_NOT_APPLIED}:receipt:{ref}" for _, ref in rr._facts(row.links, "")[rr.EFFECT_NOT_APPLIED]]
    applied, gaps = _vouched(row, previous, rr.EFFECT_READ_BACK)
    refs = {ref for _, ref in applied}
    read_back = {r["gate_outcome_id"] for r in receipts if r["receipt_id"] in refs}
    waiting = [f"permit:{p['outcome_id']}" for p in permits if p["outcome_id"] not in read_back]
    if failed:
        return _reading(NOT_MET, "a receipt says that a permitted action was not applied", applied, [*failed, *waiting, *gaps])
    if waiting:
        return _reading(
            NOT_MET, f"{len(waiting)} of {len(permits)} permitted actions have no receipt that says they were applied",
            applied, [*waiting, *gaps],
        )
    return _reading(MET, "every permitted action is read back as applied", applied, gaps)


def _restoration(row, last: dict) -> dict:
    state, gaps = last["state"], last["gaps"]
    if state not in rr.RECOVERED:
        return _reading(NOT_MET, f"the recovery stands at {state}", still_open=gaps)
    accepted = [
        (c["witness"]["kind"], c["witness"]["ref"]) for c in row.conditions if c["condition"] == rr.OWNER_ACCEPTED
    ]
    if gaps or (state == st.RECOVERY_ACCEPTED and last["release"] != st.PASS):
        return _reading(NOT_MET, f"the recovery stands at {state} with a gap left", accepted, gaps)
    if state == st.RECOVERY_ACCEPTED:
        return _reading(MET, "the owner has accepted the recovery, and no gap is left", accepted)
    return _reading(
        MET, f"the service is restored with {len(last['restrictions'])} restriction(s) named, and no gap is left"
    )


def _worded(word: dict) -> dict:
    """A gate that rests on a person's word, as that word reads now."""
    reading = {"open": MET, "not_open": NOT_MET}.get(word["reads"], NOT_RECORDED)
    return _reading(reading, word["why"], [("recovery_entry", word["witness"])])


def gates_of(finding, steps: list, read: list[dict], revisions: list, words: dict | None = None) -> list[dict]:
    """The eight gates of ``finding``'s recovery, in order: read off the last of its
    ``steps`` (oldest first), as its read serves it (the last of ``read``), the
    incident's scope ``revisions`` (oldest first), and the ``words`` people recorded on the
    three gates that rest on one (:func:`assurance.records.recovery_reads.words_of`). Pure."""
    row = steps[-1] if steps else None
    previous = steps[-2] if len(steps) > 1 else None

    def judged(name: str) -> dict:
        if name in _HELD_NOWHERE:
            if words and name in words:
                return _worded(words[name])
            return _reading(NOT_RECORDED, _HELD_NOWHERE[name])
        if name == "scope":
            return _scope(finding, row, revisions)
        if row is None:
            return _reading(NOT_RECORDED, _NO_STEP)
        if name == "restoration":
            return _restoration(row, read[-1])
        return {"repair_plan": _repair_plan, "validation": _validation, "execution": _execution}[name](row, previous)

    return [
        {"gate": number, "name": name, "condition": condition, **judged(name)}
        for number, (name, condition) in enumerate(GATES, 1)
    ]
