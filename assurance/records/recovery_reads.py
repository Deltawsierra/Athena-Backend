"""An incident's way back to service, read: its eight gates, whether service is back, whether
remote control is trusted, the runbook in its order, and whether the recovery is closed.

Read off what people recorded (:mod:`.recoveries`) and off the incident's recovery record
(:mod:`assurance.recovery_gates`), at the reader's own moment. Nothing here is stored, and
nothing here is typed.

**A gate reads one of three words** (:func:`_gate`):

- ``open``: a named person said so, everything their word rests on still stands, and for the
  five gates the recovery record can judge (scope, repair plan, validation, execution,
  restoration) the record reads ``met`` at this moment. A person's word never outweighs the
  record;
- ``not open``: a person said so, or the record reads ``not_met``;
- ``not known``: everything else. Nobody has said anything, the word is that it is not known,
  the record holds nothing to judge by, or the word cannot be read any more.

**A gate that is not open can be accepted** by a named person, for a reason and until an end.
It still reads what it reads: an acceptance lets it be passed and never opens it. It ends at
its end, and as soon as somebody says something new about the gate.

**Service reads back only while all eight gates are open or accepted.** Where one falls, the
word that called service back no longer stands, and the reading says which gate. ``recovered``
is true only where service is back, all eight gates are open, none is only accepted, and
remote control is trusted or there is none.

**A closed recovery** stands while service is back, every step of the runbook is done, no
access given for the repair is left, and no other way to the same effect is open, or a named
person carries what is left until an end.

It measures nothing, starts nothing and holds nothing back: no stop, pause, revoke or
withdrawal reads it.
"""

from __future__ import annotations

from datetime import datetime

from django.contrib.auth import get_user_model
from django.utils import timezone

from assurance import incident_scope

from . import evidence as ev
from .models import RecoveryAct, RecoveryEntry, RepairPlan, RepairPlanAct

SCHEMA = "mythos.recovery-entry/v1"
OPEN, NOT_OPEN, NOT_KNOWN = "open", "not_open", "not_known"
SERVICE, REMOTE_CONTROL, RUNBOOK, CLOSURE = "service", "remote_control", "runbook", "closure"
AUTHORITY, PRESERVATION, EXPLANATION = "authority", "preservation", "explanation"
#: The gates no other record can judge: a person's word, and what it rests on, is all there is.
TYPED = (AUTHORITY, PRESERVATION, EXPLANATION)
BACK, NOT_BACK = "back", "not_back"
TRUSTED, NOT_TRUSTED, NONE_THERE = "trusted", "not_trusted", "none"
CLOSED, OPEN_AGAIN = "closed", "open_again"
IN_ORDER = "in_order"
#: What each word reads as. A page shows these and no other.
READS = {
    OPEN: "open", NOT_OPEN: "not open", NOT_KNOWN: "not known", BACK: "back", NOT_BACK: "not back",
    TRUSTED: "trusted", NOT_TRUSTED: "not trusted yet", NONE_THERE: "there is none", CLOSED: "closed",
    OPEN_AGAIN: "open again",
}
NO_LONGER = "no longer stands"
UNREADABLE = "the word on record cannot be read: it is not as it was recorded"
NOBODY = "nobody has said so"

ACCEPT_GATE, STEP_DONE = "accept_gate", "step_done"
#: A thing a word rests on that is held somewhere else, in words. Nothing here looks at it.
ELSEWHERE = "elsewhere"
#: What settles an access that was given, and another way to the same effect.
TAKEN_BACK, WAY_CLOSED = "taken_back", "closed"
MAX_HISTORY = 200


def gate_conditions() -> dict[str, str]:
    """The eight gates in order, and what each is judged by."""
    from assurance.recovery_gates import GATES

    return dict(GATES)


def digest(row: RecoveryEntry) -> str:
    """``sha256:`` over everything an entry says, who said it and when."""
    from assurance.closure_evidence import canonical_digest

    return canonical_digest({
        "schema": SCHEMA, "deployment": str(row.deployment.uuid), "finding": row.finding_ref, "part": row.part,
        "version": row.version, "supersedes": row.supersedes, "says": row.says, "why": row.why,
        "document": row.document, "rests_on": row.rests_on, "owner": [row.owner_ref, row.owner_name],
        "by": [row.by_ref, row.by_name], "at": row.at.isoformat(),
    })


def intact(row: RecoveryEntry) -> bool:
    try:
        return digest(row) == row.content_digest
    except (TypeError, ValueError):
        return False


# ------------------------------------------------------------------------ what is there


class _Around:
    """Everything the readings of some incidents need, in a fixed number of queries."""

    def __init__(self, deployment, findings: list, at: datetime):
        self.deployment, self.at = deployment, at
        refs = [str(one.uuid) for one in findings]
        self.entries: dict[str, list[RecoveryEntry]] = {ref: [] for ref in refs}
        for row in RecoveryEntry.objects.filter(deployment_id=deployment.pk, finding_ref__in=refs).order_by("id"):
            row.deployment = deployment
            self.entries[row.finding_ref].append(row)
        self.acts: dict[str, list[RecoveryAct]] = {ref: [] for ref in refs}
        for act in RecoveryAct.objects.filter(deployment_id=deployment.pk, finding_ref__in=refs).order_by("id"):
            self.acts[act.finding_ref].append(act)
        self._people_and_records()
        self._access(refs)
        self.records = _record_readings(findings, at)

    def _people_and_records(self) -> None:
        named, people = set(), set()
        for rows in self.entries.values():
            for row in heads_of(rows).values():
                named |= {(one["kind"], one["ref"]) for one in _rests_on(row) if one["kind"] != ELSEWHERE}
                if row.owner_ref:
                    people.add(row.owner_ref)
        self.standing = ev.standing(self.deployment, named) if named else set()
        ids = [int(ref.removeprefix("user:")) for ref in people if ref.removeprefix("user:").isdigit()]
        active = get_user_model().objects.filter(pk__in=ids, is_active=True).values_list("pk", flat=True) if ids else ()
        self.active = {incident_scope.person_ref(pk) for pk in active}

    def _access(self, refs: list[str]) -> None:
        """What the newest repair plan of each incident says was given and not taken back."""
        newest: dict[str, RepairPlan] = {}
        for plan in RepairPlan.objects.filter(deployment_id=self.deployment.pk, finding_ref__in=refs).order_by("version"):
            newest[plan.finding_ref] = plan
        back = set(RepairPlanAct.objects.filter(
            plan_id__in=[plan.pk for plan in newest.values()], act=TAKEN_BACK).values_list("plan_id", "item"))
        self.access = {
            ref: [one["what"] for n, one in enumerate(plan.document["access"], 1) if (plan.pk, n) not in back]
            for ref, plan in newest.items()}


def heads_of(rows: list[RecoveryEntry]) -> dict[str, RecoveryEntry]:
    """The newest entry of each part, of ``rows`` oldest first."""
    heads: dict[str, RecoveryEntry] = {}
    for row in rows:
        if row.part not in heads or row.version > heads[row.part].version:
            heads[row.part] = row
    return heads


def _rests_on(row: RecoveryEntry) -> list[dict]:
    """Everything the entry's word rests on, that of each fact of an explanation included."""
    named = [*row.rests_on] if isinstance(row.rests_on, list) else []
    if row.part == EXPLANATION and isinstance(row.document, dict):
        for fact in row.document.get("facts") or []:
            named += fact["rests_on"]
    return named


def _record_readings(findings: list, at: datetime) -> dict[str, dict]:
    """What the recovery record of each incident says of the gates it can judge."""
    from assurance import recovery_record as rr
    from assurance.recovery_gates import gates_of

    steps = rr._steps_of([one.pk for one in findings])
    revisions = incident_scope.revisions_of([one.pk for one in findings])
    out = {}
    for one in findings:
        mine, scope = steps.get(one.pk, []), revisions.get(one.pk, [])
        read = rr.served_steps(mine, scope, at)
        out[str(one.uuid)] = {gate["name"]: gate for gate in gates_of(one, mine, read, scope) if gate["name"] not in TYPED}
    return out


# --------------------------------------------------------------------------- the gates


def typed_reading(row: RecoveryEntry | None, standing: set, active: set) -> tuple[str, str]:
    """What the word on one gate reads as by itself, and why."""
    if row is None:
        return NOT_KNOWN, NOBODY
    if not intact(row):
        return NOT_KNOWN, UNREADABLE
    if row.says != OPEN:
        return row.says, row.why
    fallen = [one for one in _rests_on(row) if one["kind"] != ELSEWHERE and (one["kind"], one["ref"]) not in standing]
    if fallen:
        return NOT_KNOWN, f"{len(fallen)} of the {len(_rests_on(row))} records it rests on no longer stand"
    if row.part == AUTHORITY and row.owner_ref not in active:
        return NOT_KNOWN, f"{row.owner_name}, who was in charge, is no longer an active account"
    return OPEN, "a named person said so"


def _gate(name: str, around: _Around, ref: str, head: RecoveryEntry | None) -> tuple[str, str]:
    reads, because = typed_reading(head, around.standing, around.active)
    if name in TYPED or reads != OPEN:
        return reads, because
    record = around.records[ref][name]
    if record["reading"] == "met":
        return OPEN, f"{because}, and the recovery record shows it: {record['why']}"
    said = NOT_OPEN if record["reading"] == "not_met" else NOT_KNOWN
    return said, f"{because}, and the recovery record does not show it: {record['why']}"


def _accepted(name: str, head: RecoveryEntry | None, acts: list[RecoveryAct], at: datetime) -> dict | None:
    """The acceptance of the gate ``name`` in force at ``at``: the newest, until its end, and
    only while nobody has said anything new about the gate since."""
    mine = [one for one in acts if one.act == ACCEPT_GATE and one.subject == name]
    if not mine:
        return None
    last = mine[-1]
    if last.until <= at or last.document.get("word") != (None if head is None else head.content_digest):
        return None
    return {"by": last.by_ref, "name": last.by_name, "why": last.said, "until": last.until.isoformat(),
            "at": last.at.isoformat()}


def _word(row: RecoveryEntry | None) -> dict | None:
    if row is None:
        return None
    readable = intact(row)
    return {
        "uuid": str(row.uuid), "version": row.version, "digest": row.content_digest, "readable": readable,
        "says": row.says if readable else None, "why": (row.why or None) if readable else None,
        "document": row.document if readable else None, "rests_on": row.rests_on if readable else None,
        "by": row.by_ref, "name": row.by_name, "at": row.at.isoformat(),
    }


def _gates(around: _Around, ref: str, heads: dict) -> list[dict]:
    out = []
    for number, (name, condition) in enumerate(gate_conditions().items(), 1):
        head = heads.get(name)
        reads, because = _gate(name, around, ref, head)
        accepted = None if reads == OPEN else _accepted(name, head, around.acts[ref], around.at)
        record = around.records[ref].get(name)
        out.append({
            "gate": number, "name": name, "condition": condition, "reads": READS[reads], "because": because,
            "accepted": accepted, "passes": reads == OPEN or accepted is not None, "word": _word(head),
            "record": None if record is None else {key: record[key] for key in ("reading", "why", "open")},
        })
    return out


def holding(gates: list[dict]) -> list[str]:
    """What stands between these gates and service: each that is neither open nor accepted."""
    return [f"gate {one['gate']}, {one['name']}, is {one['reads']}: {one['because']}" for one in gates if not one["passes"]]


# ------------------------------------------------------------- the runbook and the closure


def steps_done(acts: list[RecoveryAct]) -> dict[str, RecoveryAct]:
    return {one.subject: one for one in acts if one.act == STEP_DONE}


def _runbook(head: RecoveryEntry | None, acts: list[RecoveryAct]) -> dict | None:
    if head is None:
        return None
    readable, done = intact(head), steps_done(acts)

    def served(act: RecoveryAct | None) -> dict | None:
        return None if act is None else {
            "by": act.by_ref, "name": act.by_name, "at": act.at.isoformat(), "said": act.said or None,
            "out_of_turn": bool(act.document["before_it"]), "before_it": act.document["before_it"]}

    steps = [
        {"step": n, **one, "done": served(done.get(one["what"]))} for n, one in enumerate(head.document["steps"], 1)
    ] if readable else None
    named = {one["what"] for one in steps or ()}
    return {
        "word": _word(head), "steps": steps, "step_count": None if steps is None else len(steps),
        "done_count": None if steps is None else sum(one["done"] is not None for one in steps),
        "out_of_turn_count": sum(bool(one.document["before_it"]) for one in done.values()),
        # A step that was done and that a later order no longer names is shown, never dropped.
        "done_and_no_longer_named": [{"what": what, **served(act)} for what, act in done.items() if what not in named],
    }


def closure_missing(document: dict, *, service_reads: str, runbook: dict | None, access: list[str], at: datetime) -> list[str]:
    """Everything that keeps a recovery from being closed on ``document``."""
    missing = [] if service_reads == READS[BACK] else ["service is not back"]
    if runbook is None or runbook["steps"] is None:
        missing.append("no order of the runbook is on record that can be read")
    else:
        missing += [f"step {one['step']} is not done: {one['what']}" for one in runbook["steps"] if one["done"] is None]

    def held(one: dict, settled: str, said: str) -> list[str]:
        if one["state"] == settled:
            return []
        carried = one["carried"]
        if carried is None:
            return [said]
        return [f"{said}, and it was carried only until {carried['until'][:10]}"] if ended(carried["until"], at) else []

    for one in document["access"]:
        state = "is still there" if one["state"] == "left" else "is not known to be taken back"
        missing += held(one, TAKEN_BACK, f"the access to {one['what']}, held by {one['held_by']}, {state}")
    for one in document["ways"]:
        state = "is open" if one["state"] == "open" else "was not looked at"
        missing += held(one, WAY_CLOSED, f"another way to the same effect {state}: {one['way']}")
    named = {one["what"] for one in document["access"]}
    missing += [f"the repair plan gave an access that this closure does not name: {what}" for what in access if what not in named]
    return missing


def ended(until: str, at: datetime) -> bool:
    return datetime.fromisoformat(until) <= at


# --------------------------------------------------------------------------- one incident


def _service(head: RecoveryEntry | None, gates: list[dict]) -> tuple[str, str]:
    if head is None:
        return READS[NOT_KNOWN], NOBODY
    if not intact(head):
        return READS[NOT_KNOWN], UNREADABLE
    if head.says != BACK:
        return READS[head.says], head.why
    fallen = holding(gates)
    if fallen:
        return NO_LONGER, f"service was called back, and since then {'; '.join(fallen)}"
    return READS[BACK], f"{head.by_name} called it back, and all eight gates are open or accepted"


def _remote_control(head: RecoveryEntry | None, standing: set) -> tuple[str, str]:
    if head is None:
        return READS[NOT_KNOWN], NOBODY
    if not intact(head):
        return READS[NOT_KNOWN], UNREADABLE
    if head.says != TRUSTED:
        return READS[head.says], head.why
    if any(one["kind"] != ELSEWHERE and (one["kind"], one["ref"]) not in standing for one in head.rests_on):
        return READS[NOT_KNOWN], "a record this rests on no longer stands"
    return READS[TRUSTED], "a named person said so"


def _headline(service: str, remote: str, opened: int, accepted: int, total: int) -> tuple[bool, str]:
    """Whether the incident may be called recovered, and the one sentence a page begins with."""
    if service != READS[BACK]:
        begins = "Service was called back, and that no longer stands." if service == NO_LONGER else (
            "Whether service is back is not known." if service == READS[NOT_KNOWN] else "Service is not back.")
        return False, f"{begins} {opened} of {total} gates are open."
    gates = f"all {total} gates are open" if not accepted else (
        f"{opened} of {total} gates are open and {accepted} of {total} {'is' if accepted == 1 else 'are'} accepted but not open")
    control = {
        READS[TRUSTED]: "remote control is trusted", READS[NONE_THERE]: "there is no remote control",
        READS[NOT_TRUSTED]: "remote control is not trusted yet",
    }.get(remote, "whether remote control can be trusted is not known")
    recovered = not accepted and remote in (READS[TRUSTED], READS[NONE_THERE])
    return recovered, f"{'Recovered: service' if recovered else 'Service'} is back, {gates}, and {control}."


def _owner(row: RecoveryEntry | None) -> dict | None:
    return None if row is None or not row.owner_ref else {"ref": row.owner_ref, "name": row.owner_name}


def _incident(finding, around: _Around) -> dict:
    ref = str(finding.uuid)
    rows, acts = around.entries[ref], around.acts[ref]
    heads = heads_of(rows)
    gates = _gates(around, ref, heads)
    service, service_why = _service(heads.get(SERVICE), gates)
    remote, remote_why = _remote_control(heads.get(REMOTE_CONTROL), around.standing)
    runbook, closure = _runbook(heads.get(RUNBOOK), acts), heads.get(CLOSURE)
    opened = sum(one["reads"] == READS[OPEN] for one in gates)
    accepted = sum(one["accepted"] is not None for one in gates)
    recovered, headline = _headline(service, remote, opened, accepted, len(gates))
    if closure is None:
        closed, closed_why, missing = "not closed", NOBODY, []
    elif not intact(closure):
        closed, closed_why, missing = READS[NOT_KNOWN], UNREADABLE, []
    elif closure.says != CLOSED:
        closed, closed_why, missing = READS[OPEN_AGAIN], closure.why, []
    else:
        missing = closure_missing(
            closure.document, service_reads=service, runbook=runbook, access=around.access.get(ref, []), at=around.at)
        closed = NO_LONGER if missing else READS[CLOSED]
        closed_why = "it was closed, and since then something is open again" if missing else f"{closure.by_name} closed it"
    return {
        "finding": ref, "finding_title": finding.title, "finding_status": finding.status, "as_of": around.at.isoformat(),
        "recovered": recovered, "headline": headline,
        "gates": gates, "gate_count": len(gates), "open_count": opened, "accepted_count": accepted,
        "between_here_and_service": holding(gates),
        "service": {"reads": service, "because": service_why, "owner": _owner(heads.get(SERVICE)), "word": _word(heads.get(SERVICE))},
        "remote_control": {
            "reads": remote, "because": remote_why, "owner": _owner(heads.get(REMOTE_CONTROL)),
            "word": _word(heads.get(REMOTE_CONTROL))},
        "runbook": runbook, "access_not_taken_back": around.access.get(ref),
        "closure": {"reads": closed, "because": closed_why, "missing": missing, "word": _word(closure)},
        # Every word that was ever said, the newest first: what replaced what, and why.
        "history": [
            {"part": row.part, "version": row.version, "says": row.says, "why": row.why or None, "by": row.by_ref,
             "name": row.by_name, "at": row.at.isoformat()} for row in reversed(rows[-MAX_HISTORY:])],
        "history_count": len(rows),
    }


def serve(deployment, findings: list, *, at: datetime | None = None) -> list[dict]:
    """Each of ``findings`` as its way back to service reads now, in a fixed number of queries."""
    around = _Around(deployment, findings, timezone.now() if at is None else at)
    return [_incident(finding, around) for finding in findings]


def page(deployment, *, finding: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s incidents somebody recorded a word of, the newest incident
    first; or the one incident ``finding``, whether or not a word of it is on record."""
    from assurance.models import Finding

    rows = Finding.objects.filter(deployment_id=deployment.pk)
    if finding is not None:
        rows = rows.filter(uuid=finding)
    else:
        named = RecoveryEntry.objects.filter(deployment_id=deployment.pk).values_list("finding_ref", flat=True).distinct()
        rows = rows.filter(uuid__in=list(named))
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "recoveries": serve(deployment, shown), "recovery_count": total,
        "returned": len(shown), "truncated": offset + len(shown) < total, "page_size": page_size, "offset": offset,
    }


def words_of(deployment, findings: list) -> dict[str, dict]:
    """How the word on each gate only a person can judge reads now, for each of ``findings`` of
    one system: what the recovery record shows beside the gates it judges itself."""
    if not findings:
        return {}
    refs = [str(one.uuid) for one in findings]
    rows: dict[str, list] = {ref: [] for ref in refs}
    for row in RecoveryEntry.objects.filter(
            deployment_id=deployment.pk, finding_ref__in=refs, part__in=TYPED).order_by("id"):
        row.deployment = deployment
        rows[row.finding_ref].append(row)
    if not any(rows.values()):
        return {}
    heads = {ref: heads_of(mine) for ref, mine in rows.items()}
    every = [row for mine in heads.values() for row in mine.values()]
    named = {(one["kind"], one["ref"]) for row in every for one in _rests_on(row) if one["kind"] != ELSEWHERE}
    standing = ev.standing(deployment, named) if named else set()
    owners = [int(row.owner_ref.removeprefix("user:")) for row in every if row.owner_ref]
    active = {incident_scope.person_ref(pk) for pk in get_user_model().objects.filter(
        pk__in=owners, is_active=True).values_list("pk", flat=True)} if owners else set()
    return {
        ref: {part: {"reads": reads, "why": why, "witness": str(row.uuid)}
              for part, row in mine.items() for reads, why in [typed_reading(row, standing, active)]}
        for ref, mine in heads.items()}


# ---------------------------------------------------------------------------- as a page


def _sentence(words: str) -> str:
    """``words`` as one sentence of the page, whether or not whoever wrote them ended it."""
    return f"{words[:1].upper()}{words[1:].rstrip('.')}."


def _of_a_word(document: dict) -> list[str]:
    """What a word on a gate holds, a line for each thing."""
    out = [f"In charge: {document['in_charge']['name']}"] if "in_charge" in document else []
    for name, said in (("may", "May be done"), ("may_not", "May not be done"), ("stops_when", "Stops when")):
        out += [_sentence(f"{said}: {one}") for one in document.get(name, ())]
    out += [_sentence(f"Kept: {one['what']}, in {one['where']}") for one in document.get("kept", ())]
    out += [_sentence(f"Not kept: {one['what']}, because {one['why']}") for one in document.get("not_kept", ())]
    out += [_sentence(f"Fact: {one['text']}") for one in document.get("facts", ())]
    return out + [_sentence(f"Guess, not a fact: {one['text']}") for one in document.get("guesses", ())]


def _of_the_gates(gates: list[dict]) -> list[str]:
    out = []
    for one in gates:
        word, accepted = one["word"], one["accepted"]
        out += [f"  {one['gate']}. {one['name'].replace('_', ' ')}: {one['reads'].upper()}",
                f"     {_sentence('Asked: ' + one['condition'])}", f"     {_sentence(one['because'])}"]
        if word:
            out.append(f"     Said by {word['name']} on {word['at'][:10]}.")
            out += [f"     {line}" for line in _of_a_word(word["document"] or {})]
        if accepted:
            said = f"Accepted all the same by {accepted['name']} until {accepted['until'][:10]}: {accepted['why']}"
            out.append(f"     {_sentence(said)}")
    return out


def _of_the_runbook(runbook: dict | None) -> list[str]:
    if runbook is None or runbook["steps"] is None:
        return ["Runbook: no order is on record that can be read."]
    out = [f"Runbook: {runbook['done_count']} of {runbook['step_count']} steps done, {runbook['out_of_turn_count']} out of turn"]
    for one in runbook["steps"]:
        done = one["done"]
        out.append(f"  {one['step']}. {one['what']}: " + ("not done" if done is None else f"done, {done['name']}, {done['at'][:10]}"))
        if done and done["out_of_turn"]:
            out.append(f"     Out of turn. Not done yet at that moment: {'; '.join(done['before_it'])}")
    return out


def text(read: dict, deployment) -> str:
    """One incident's way back as a page of plain text, for somebody outside the console."""
    out = [f"From incident back to service: {read['finding_title']}",
           f"System: {deployment.name}. Read on {read['as_of'][:10]} at {read['as_of'][11:16]} UTC.", "", read["headline"], "",
           f"The eight gates ({read['open_count']} of {read['gate_count']} open, {read['accepted_count']} accepted and not open)",
           *_of_the_gates(read["gates"]), ""]
    for name, part in (("Service", read["service"]), ("Remote control", read["remote_control"])):
        owner = f"Answers for it: {part['owner']['name']}" if part["owner"] else "Nobody is named who answers for it"
        out += [f"{name}: {part['reads']}. {owner}.", f"  {_sentence(part['because'])}"]
    out += ["", *_of_the_runbook(read["runbook"]), "",
            f"Recovery: {read['closure']['reads']}. {_sentence(read['closure']['because'])}"]
    out += [f"  - {_sentence(one)}" for one in read["closure"]["missing"]]
    return "\n".join(out) + "\n"
