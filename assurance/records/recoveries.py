"""An incident's way back to service, recorded: each of eight gates, whether service is back,
whether remote control is trusted, the order of the runbook, and that the recovery is closed.

:func:`record` is the only writer of :class:`RecoveryEntry`, :func:`act` the only one of
:class:`RecoveryAct`. What an incident reads as now is :mod:`.recovery_reads`.

**An entry** is one named person's word on one part of one incident, with what it rests on.

- *A gate* is ``open``, ``not_open`` or ``not_known``. Three gates rest on a person's word
  alone, and an open one says it in full: who is in charge, what may and may not be done and
  what stops them (``authority``); what was kept and where, and what was not and why
  (``preservation``); and facts, each with what it rests on, apart from guesses, each with
  what would settle it (``explanation``). The other five are judged by the recovery record,
  and are opened only where that record shows it.
- *Service* is called ``back`` only while all eight gates are open, or accepted by a named
  person for a reason and until an end. The entry keeps how each gate stood.
- *Remote control* is ``trusted``, ``not_trusted``, ``not_known`` or ``none`` (there is none).
  A record of this service that ``trusted`` rests on is fresh and about this very incident
  (:mod:`.admission`), or the word is refused.
  It has an owner of its own, and service can be back while it is not trusted.
- *The runbook* is its steps, in order.
- *The closure* asks where access was looked for and what is left, and which other ways to the
  same effect there are and whether each is closed. It is refused while a step is not done, an
  access is left or a way is open, unless a named reason carries that one until an end.

**A change is the next entry**, and says why it replaces the one before. A word that opens
something names the entry it was read against (``supersedes``), so that nobody opens a gate
on a page that has moved. A word that takes something back is never refused for that.

**An act** is that a gate which is not open is accepted, by somebody else than whoever said
so, or that a step of the runbook was done. A step done before its turn is recorded with the
steps that were not done yet, and is shown so from then on.

Nothing here brings a service back, gives or takes an access, or starts or stops anything: it
records what people decided. No stop, pause, revoke or withdrawal reads it or waits for it.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from assurance.incident_scope import person_ref

from . import admission
from . import evidence as ev
from . import recovery_reads as rd
from .models import RecoveryAct, RecoveryEntry
from .refusals import RecordRefused, only
from .repair_plans import _items as items_of
from .repair_plans import _person as person_named
from .repair_plans import _text as text_of

GATE_WORDS = (rd.OPEN, rd.NOT_OPEN, rd.NOT_KNOWN)
#: The words each part takes beside the gates', and those of all that open something.
WORDS = {
    rd.SERVICE: (rd.BACK, rd.NOT_BACK, rd.NOT_KNOWN),
    rd.REMOTE_CONTROL: (rd.TRUSTED, rd.NOT_TRUSTED, rd.NOT_KNOWN, rd.NONE_THERE),
    rd.RUNBOOK: (rd.IN_ORDER,), rd.CLOSURE: (rd.CLOSED, rd.OPEN_AGAIN),
}
OPENS = frozenset({rd.OPEN, rd.BACK, rd.TRUSTED, rd.NONE_THERE, rd.IN_ORDER, rd.CLOSED})
#: The longest a gate is accepted for, or a thing left open is carried for.
LONGEST = timedelta(days=90)
MAX_RESTS_ON = ev.MAX_NAMED
MAX_STEP = 200
_FIELDS = frozenset({"finding", "part", "says", "why", "supersedes", "document", "rests_on", "owner"})
_TRIES = 3


# ------------------------------------------------------------------- what an entry holds


def _object(value: object, what: str, fields: tuple[str, ...]) -> dict:
    if not isinstance(value, dict) or set(value) != set(fields):
        raise RecordRefused("document_malformed", f"{what} has exactly {', '.join(fields)}")
    return value


def _texts(value: object, what: str, least: int) -> list[str]:
    return [text_of(one, f"each of {what}") for one in items_of(value, what, least)]


def _rests_on(deployment, value: object, what: str) -> list[dict]:
    """The records ``value`` names, each of this deployment and standing now, and in words what
    is held elsewhere."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_RESTS_ON:
        raise RecordRefused("rests_on_nothing", f"{what} rests on 1 to {MAX_RESTS_ON} things, each a kind and a ref")
    here, out = [], []
    for one in value:
        _object(one, "each thing a word rests on", ("kind", "ref"))
        if one["kind"] == rd.ELSEWHERE:
            out.append({"kind": rd.ELSEWHERE, "ref": text_of(one["ref"], "what is held elsewhere", 300)})
        else:
            here.append(one)
            out.append({"kind": one["kind"], "ref": one["ref"]})
    if here:
        wrong = ev.malformed(here)
        if wrong is not None:
            raise RecordRefused("evidence_malformed", f"{wrong}, or {rd.ELSEWHERE} with a ref in words")
        named = ev.pairs_of(here)
        if set(named) - ev.standing(deployment, named):
            raise RecordRefused("evidence_unknown", "a record named here is none of this deployment's that stands now")
    return out


def _authority(deployment, given: object) -> tuple[dict, object]:
    given = _object(given, "the word on authority", ("in_charge", "may", "may_not", "stops_when"))
    person = person_named("in_charge", given["in_charge"])
    return {
        "in_charge": {"ref": person_ref(person.pk), "name": person.get_username()},
        "may": _texts(given["may"], "may", 1), "may_not": _texts(given["may_not"], "may_not", 0),
        "stops_when": _texts(given["stops_when"], "stops_when", 1),
    }, person


def _pairs(value: object, what: str, fields: tuple[str, str], least: int) -> list[dict]:
    return [
        {name: text_of(one[name], f"{name} of {what}") for name in fields}
        for one in items_of(value, what, least) if _object(one, f"each of {what}", fields)]


def _preservation(deployment, given: object) -> dict:
    given = _object(given, "the word on preservation", ("kept", "not_kept"))
    return {"kept": _pairs(given["kept"], "kept", ("what", "where"), 1),
            "not_kept": _pairs(given["not_kept"], "not_kept", ("what", "why"), 0)}


def _explanation(deployment, given: object) -> dict:
    given = _object(given, "the word on explanation", ("facts", "guesses"))
    facts = []
    for one in items_of(given["facts"], "facts", 1):
        _object(one, "each of facts", ("text", "rests_on"))
        facts.append({"text": text_of(one["text"], "a fact"), "rests_on": _rests_on(deployment, one["rests_on"], "a fact")})
    return {"facts": facts, "guesses": _pairs(given["guesses"], "guesses", ("text", "would_settle"), 0)}


def _runbook(given: object) -> dict:
    given = _object(given, "the runbook", ("steps",))
    steps = []
    for one in items_of(given["steps"], "steps", 1):
        _object(one, "each of steps", ("what", "gate"))
        if one["gate"] is not None and one["gate"] not in rd.gate_conditions():
            raise RecordRefused("gate_unknown", f"a step belongs to no gate, or to one of {', '.join(rd.gate_conditions())}")
        steps.append({"what": text_of(one["what"], "a step", MAX_STEP), "gate": one["gate"]})
    if len({one["what"] for one in steps}) != len(steps):
        raise RecordRefused("list_malformed", "each step is named once, in words of its own")
    return {"steps": steps}


def _until(value: object, now: datetime) -> datetime:
    try:
        until = parse_datetime(value) if isinstance(value, str) else None
    except ValueError:
        until = None
    if until is None or timezone.is_naive(until):
        raise RecordRefused("end_malformed", "the end is a moment with its time zone, as 2026-01-31T12:00:00Z")
    if not now < until <= now + LONGEST:
        raise RecordRefused("end_malformed", f"the end is after now and at most {LONGEST.days} days away")
    return until


def _closure(given: object, now: datetime) -> dict:
    given = _object(given, "a closure", ("access_looked_for", "access", "ways_looked_for", "ways"))

    def left(name: str, fields: tuple[str, ...], states: tuple[str, ...]) -> list[dict]:
        out = []
        for one in items_of(given[name], name, 0):
            _object(one, f"each of {name}", (*fields, "state", "carried"))
            if one["state"] not in states:
                raise RecordRefused("state_unknown", f"the state of each of {name} is one of {', '.join(states)}")
            carried = one["carried"]
            if carried is not None:
                _object(carried, "what is carried", ("why", "until"))
                carried = {"why": text_of(carried["why"], "why it is carried"), "until": _until(carried["until"], now).isoformat()}
            out.append({**{field: text_of(one[field], f"{field} of {name}") for field in fields},
                        "state": one["state"], "carried": carried})
        return out

    return {
        "access_looked_for": text_of(given["access_looked_for"], "access_looked_for"),
        "access": left("access", ("what", "held_by"), (rd.TAKEN_BACK, "left", "not_known")),
        "ways_looked_for": text_of(given["ways_looked_for"], "ways_looked_for"),
        "ways": left("ways", ("way",), (rd.WAY_CLOSED, "open", "not_looked_at")),
    }


# --------------------------------------------------------------------------- recording


def finding_of(deployment, ref: object):
    from assurance.models import Finding

    if not isinstance(ref, str) or ev._UUID.fullmatch(ref) is None:
        raise RecordRefused("subject_malformed", "a recovery is of one incident, named by its finding's uuid")
    finding = Finding.objects.filter(deployment_id=deployment.pk, uuid=ref).select_related("deployment").first()
    if finding is None:
        raise RecordRefused("subject_unknown", "no finding of this deployment has that uuid")
    return finding


def _head(deployment, ref: str, part: str) -> RecoveryEntry | None:
    row = RecoveryEntry.objects.filter(
        deployment_id=deployment.pk, finding_ref=ref, part=part).order_by("-version").first()
    if row is not None:
        row.deployment = deployment
    return row


def _opening(deployment, finding, part: str, says: str, body: dict, now: datetime) -> tuple[dict, list, object]:
    """What a word that opens something holds: its document, what it rests on, and the person
    it puts in charge. Refused where it is not so."""
    given, named, person = body.get("document"), body.get("rests_on"), None
    judged = part in rd.gate_conditions() and part not in rd.TYPED
    if (judged or part == rd.SERVICE) and (given is not None or named is not None):
        raise RecordRefused("read_not_said", f"what {part} rests on is read from the record, and is not posted")
    if part in (rd.EXPLANATION, rd.RUNBOOK, rd.CLOSURE) and named is not None:
        raise RecordRefused("field_unrecognised", f"{part} takes its document and no rests_on")
    if part == rd.REMOTE_CONTROL and given is not None:
        raise RecordRefused("field_unrecognised", f"{part} takes no document")
    if part == rd.AUTHORITY:
        document, person = _authority(deployment, given)
        return document, _rests_on(deployment, named, "who is in charge"), person
    if part == rd.PRESERVATION:
        return _preservation(deployment, given), _rests_on(deployment, named, "what was kept"), None
    if part == rd.EXPLANATION:
        return _explanation(deployment, given), [], None
    if part == rd.RUNBOOK:
        return _runbook(given), [], None
    if part == rd.REMOTE_CONTROL:
        rests_on = _rests_on(deployment, named, "the word on remote control")
        here = [one for one in rests_on if one["kind"] != rd.ELSEWHERE]
        judged = admission.of_incident(deployment, finding, here, now) if here else []
        if says == rd.TRUSTED:
            admission.carries(judged, "that remote control is trusted", or_else=len(here) < len(rests_on))
        return ({"evidence": judged} if judged else {}), rests_on, None
    [read] = rd.serve(deployment, [finding], at=now)
    if part == rd.CLOSURE:
        document = _closure(given, now)
        missing = rd.closure_missing(
            document, service_reads=read["service"]["reads"], runbook=read["runbook"],
            access=read["access_not_taken_back"] or [], at=now)
        if missing:
            raise RecordRefused("closure_incomplete", f"this recovery is not closed yet: {'; '.join(missing)}")
        return document, [], None
    if part == rd.SERVICE:
        holding = rd.holding(read["gates"])
        if holding:
            raise RecordRefused("gates_not_open", f"service is not called back yet: {'; '.join(holding)}")
        return {"gates": [
            {"name": one["name"], "reads": one["reads"], "word": (one["word"] or {}).get("digest"), "accepted": one["accepted"]}
            for one in read["gates"]]}, [], None
    [record] = [one["record"] for one in read["gates"] if one["name"] == part]
    if record["reading"] != "met":
        raise RecordRefused("record_does_not_show_it", f"the recovery record does not show that {part} is met: {record['why']}")
    witnesses = rd._record_readings([finding], now)[str(finding.uuid)][part]["witnesses"]
    return {"record": {"reading": record["reading"], "why": record["why"], "witnesses": witnesses}}, [], None


def record(deployment, body: object, *, by) -> RecoveryEntry:
    """Record ``by``'s word on one part of one incident of ``deployment``."""
    body = only(body, _FIELDS, frozenset({"finding", "part", "says"}), "a word on a recovery")
    part, says = body["part"], body["says"]
    gates = rd.gate_conditions()
    if not isinstance(part, str) or part not in (*gates, *WORDS):
        raise RecordRefused("part_unknown", f"a part is one of {', '.join((*gates, *WORDS))}")
    if says not in WORDS.get(part, GATE_WORDS):
        raise RecordRefused("word_unknown", f"{part} is said to be one of {', '.join(WORDS.get(part, GATE_WORDS))}")
    finding, now, opens = finding_of(deployment, body["finding"]), timezone.now(), says in OPENS
    ref, owned = str(finding.uuid), part in (rd.SERVICE, rd.REMOTE_CONTROL)
    if not owned and body.get("owner") is not None:
        raise RecordRefused("field_unrecognised", f"{part} takes no owner")
    owner = person_named("owner", body["owner"]) if body.get("owner") is not None else None
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    if opens:
        document, rests_on, in_charge = _opening(deployment, finding, part, says, body, now)
        owner = owner or in_charge
    else:
        if body.get("document") is not None or body.get("rests_on") is not None:
            raise RecordRefused("field_unrecognised", f"a word that {part} is {says} says why, and holds nothing else")
        document, rests_on = {}, []
    if not why and not opens:
        raise RecordRefused("reason_missing", f"why says what is known where {part} is {says}")
    for _ in range(_TRIES):
        head = _head(deployment, ref, part)
        if opens and body.get("supersedes") != (None if head is None else head.content_digest):
            raise RecordRefused(
                "supersedes_not_head", f"nothing is on record of {part} yet, so its first supersedes none" if head is None
                else f"supersedes is the digest of the newest word on {part}, version {head.version}")
        if head is not None and not why:
            raise RecordRefused("reason_missing", f"why says for what reason this replaces version {head.version}")
        if owned and owner is None and head is None:
            raise RecordRefused("owner_missing", f"owner names who answers for {part}, as user:<id>")
        owned_by = (person_ref(owner.pk), owner.get_username()) if owner is not None else (
            (head.owner_ref, head.owner_name) if owned else ("", ""))
        row = RecoveryEntry(
            deployment=deployment, finding_ref=ref, part=part, version=1 if head is None else head.version + 1,
            supersedes=None if head is None else head.content_digest, says=says, why=why, document=document,
            rests_on=rests_on, owner_ref=owned_by[0], owner_name=owned_by[1], by_ref=person_ref(by.pk),
            by_name=by.get_username(), at=now)
        row.content_digest = rd.digest(row)
        try:
            with transaction.atomic():
                row.save()
            return row
        except IntegrityError:
            if opens:
                break
    raise RecordRefused("raced", f"another word on {part} was recorded at the same moment: read it first")


def act(deployment, finding, body: object, *, by) -> RecoveryAct:
    """Record that ``by`` accepts a gate that is not open, or that a step of the runbook is done."""
    body = only(body, frozenset({"act", "subject", "why", "until", "said"}), frozenset({"act", "subject"}), "an act")
    [read] = rd.serve(deployment, [finding], at=(now := timezone.now()))
    row = RecoveryAct(
        deployment=deployment, finding_ref=str(finding.uuid), by_ref=person_ref(by.pk), by_name=by.get_username(), at=now)
    if body["act"] == rd.ACCEPT_GATE:
        _accept(row, body, read, now)
    elif body["act"] == rd.STEP_DONE:
        _done(row, body, read)
    else:
        raise RecordRefused("act_unknown", f"an act is {rd.ACCEPT_GATE} or {rd.STEP_DONE}")
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("already_recorded", "this is on record already") from None
    return row


def _accept(row: RecoveryAct, body: dict, read: dict, now: datetime) -> None:
    if "said" in body or body.get("why") is None or body.get("until") is None:
        raise RecordRefused("reason_missing", "a gate is accepted with why, and until an end")
    gate = next((one for one in read["gates"] if one["name"] == body["subject"]), None)
    if gate is None:
        raise RecordRefused("gate_unknown", f"a gate is one of {', '.join(one['name'] for one in read['gates'])}")
    if gate["reads"] == rd.READS[rd.OPEN]:
        raise RecordRefused("nothing_to_accept", f"{gate['name']} is open")
    if gate["word"] is not None and gate["word"]["by"] == row.by_ref:
        raise RecordRefused("agreed_by_the_writer", "whoever recorded the word on this gate does not accept it")
    row.act, row.subject = rd.ACCEPT_GATE, gate["name"]
    row.said, row.until = text_of(body["why"], "why"), _until(body["until"], now)
    row.document = {
        "word": None if gate["word"] is None else gate["word"]["digest"], "reads": gate["reads"], "because": gate["because"]}


def _done(row: RecoveryAct, body: dict, read: dict) -> None:
    if "why" in body or "until" in body:
        raise RecordRefused("field_unrecognised", "a step that was done takes said, and no why and no end")
    runbook = read["runbook"]
    if runbook is None or runbook["steps"] is None:
        raise RecordRefused("step_unknown", "no order of the runbook is on record that can be read")
    place = next((n for n, one in enumerate(runbook["steps"]) if one["what"] == body["subject"]), None)
    if place is None:
        raise RecordRefused("step_unknown", "the subject is one step of the runbook, in its own words")
    if runbook["steps"][place]["done"] is not None:
        raise RecordRefused("already_recorded", "this step is on record as done already")
    row.act, row.subject = rd.STEP_DONE, body["subject"]
    row.said = "" if body.get("said") is None else text_of(body["said"], "said")
    row.document = {
        "runbook": runbook["word"]["digest"],
        "before_it": [one["what"] for one in runbook["steps"][:place] if one["done"] is None]}
