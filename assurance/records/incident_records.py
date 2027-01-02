"""An incident as the shared core reads it: what happened, who did it and what it did, each judged
by itself; four verdicts on each action in it; and how long every step of the response took.

It is of an incident that is already on record here, a finding or an incident in our own products
(:func:`assurance.records.attribution.subject_of`), and there is no other list of incidents.
:func:`record` is the only writer of :class:`IncidentRecordEntry`. The rules are Mythos-Core's
(``mythos_core.incident_record``, ``impact_figure``, ``action_verdicts`` and
``action_assurance.containment``) and none is repeated. The document they checked is kept whole,
and is held to them again each time it is read.

**The record.** A question nobody answered is written as ``not_judged`` and reads "not known". A
first record may leave questions out. A correction may not: it says each of them again, so that no
answer is dropped unseen and none is carried forward unsaid.

**Who did it** is never filled from what happened. Beyond the core's own rule, a name is taken only
where a step of who was behind this incident names it on evidence that stands
(:mod:`.attribution`), in :func:`as_a_name`'s spelling. A person is not named here: that needs
another person's yes, and stays there.

**Figures.** The count of people recorded before there were labels carries none. It is shown beside
the record as "not known" under that heading, and no label is guessed.

**Four verdicts** on one action: the model, the gate, the effect, the service. Each has evidence of
its own, and one that nobody stated reads "not known".

**The times** are five instants, from the first signal to the first time the other side was seen to
refuse. A stage with an instant missing is "not known" and never no time. What could still have
happened meanwhile is an upper estimate, and no count.

It records what people said, after the event. No stop, pause, revoke or withdrawal reads it, writes
it or waits for it, and a document that is refused holds none up.
"""

from __future__ import annotations

import re

from django.db.models import Max
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from . import admission, attribution, own_incidents, versions
from .models import IncidentRecordEntry, PeopleCount
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.incident-record-entry/v1"
RECORD, VERDICTS, TIMES = "record", "verdicts", "times"
PARTS = (RECORD, VERDICTS, TIMES)
#: The judgments of a record.
QUESTIONS = ("happened", "who", "access", "action")
#: The steps of who was behind it whose value may be named here. ``person`` is none of them.
NAMED_BY = ("address", "account", "tool", "group")
RECORDED_BY = {"engine": "athena-backend", "version": "1"}
NOBODY = "nobody has said so"
UNREADABLE = "it cannot be read: it is not as it was recorded"
NO_LABEL = "it was recorded without a word on how it is known, and nobody has said it since"
APART = ("What happened, who did it and what it did are judged one by one. No answer is filled in from another, and "
         "nothing here changes a recommendation.")
INSTANTS = {
    "signal": "the first signal that could be seen", "alert": "the alert", "decision": "the decision",
    "local_restriction": "our own restriction in force", "provider_refusal": "the other side seen to refuse",
}
STAGES = {
    "signal_to_alert": "From the first signal to the alert",
    "alert_to_decision": "From the alert to the decision",
    "decision_to_local_restriction": "From the decision to our own restriction",
    "local_restriction_to_provider_refusal": "From our own restriction to the other side refusing",
}
INPUTS = {"highest_rate": "the highest rate allowed", "open_window_microseconds": "how long it was open",
          "already_queued": "what was already queued"}
UPPER = "It is an upper estimate, and no count of what happened."
MAX_ACTIONS = 50
_BODY = frozenset({"subject", "part", "action", "document", "why", "supersedes"})
_ENTRY = {RECORD: ("happened", "who", "effect", "dates", "figures"), VERDICTS: ("model", "gate", "effect", "service"),
          TIMES: ("instants", "highest_rate", "already_queued")}
_WHAT = {RECORD: "a record", VERDICTS: "a list of verdicts", TIMES: "a list of times"}
_NOT_A_NAME = re.compile(r"[^A-Za-z0-9._:/+-]+")


def digest(row: IncidentRecordEntry) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {
        "subject": [row.subject_kind, row.subject_ref], "part": row.part, "action": row.action_ref, "document": row.document})


def as_a_name(words: str) -> str:
    """``words`` as the core spells a name: what is no letter, digit or ``._:/+-`` becomes a dash."""
    return _NOT_A_NAME.sub("-", words).strip("-._:/+")[:200]


# --------------------------------------------------------------------------- recording


def _checked(check, document: dict) -> dict:
    """``document`` as the core's ``check`` takes it, or this service's own refusal of it."""
    from mythos_core.record_fields import RecordRefused as CoreRefused

    try:
        return check(document)
    except CoreRefused as exc:
        raise RecordRefused(exc.code, str(exc)) from None


def _actor(deployment, subject: dict, who: dict) -> None:
    """Refuse a name that no step of who was behind this incident shows."""
    if who["actor"] is None:
        return
    steps = attribution.read(deployment, subject, names=False)["steps"]
    shown = sorted({as_a_name(one["value"]) for one in steps if one["step"] in NAMED_BY and one["reads"] == attribution.NAMED})
    if who["actor"] not in shown:
        raise RecordRefused(
            "actor_not_shown",
            "who is named here is first shown as a step of who was behind this incident, with evidence of its own, and "
            f"is written as it stands there: {', '.join(shown) or 'no step names anybody yet'}. A person is not named here")


def _frame(deployment, now) -> dict:
    ref = str(deployment.uuid)  # the deployment is the tenant, as on the recovery receipt
    return {"tenant_id": ref, "deployment": ref, "recorded_by": dict(RECORDED_BY), "recorded_at": admission.spelled(now)}


def _record(deployment, subject: dict, said: dict, head, why: str, now) -> dict:
    from mythos_core import incident_record as ir

    effect, nobody = said.get("effect", {}), {"at": None, "source": None}
    if isinstance(effect, dict) and head is None:
        effect = {**{one: ir.not_judged(one) for one in ("access", "action")}, **effect}
    incident = f"{subject['subject_kind']}:{subject['subject_ref']}"
    document = _checked(ir.check_incident_record, {
        "schema": ir.SCHEMA, "record_id": f"{incident}:v{1 if head is None else head.version + 1}", "incident": incident,
        **_frame(deployment, now),
        "happened": said.get("happened", ir.not_judged("happened")), "who": said.get("who", ir.not_judged("who")),
        "effect": effect,
        "dates": said.get("dates", {
            "event": {"earliest": None, "latest": None, "source": None}, "discovered": nobody, "disclosed": dict(nobody),
            "latest_status": {**nobody, "status": ir.UNKNOWN}}),
        "figures": said.get("figures", []),
        "supersedes": None if head is None else f"{incident}:v{head.version}",
        # The core holds a name here. The words themselves are the row's own ``why``.
        "reason": None if head is None else as_a_name(why) or "in-the-words-beside-this-record",
    })
    _actor(deployment, subject, document["who"])
    if head is not None and versions.intact(head, digest):
        _checked(lambda later: ir.check_supersedes(head.document, later) or later, document)
    return document


def _verdicts(deployment, subject: dict, said: dict, head, action: str, now) -> dict:
    from mythos_core import action_verdicts as av

    version = 1 if head is None else head.version + 1
    return _checked(av.check_action_verdicts, {
        "schema": av.SCHEMA, "verdicts_id": f"{subject['subject_kind']}:{subject['subject_ref']}:verdicts:v{version}",
        "action_ref": action, **_frame(deployment, now), **{name: said.get(name, av.nobody_said()) for name in av.VERDICTS}})


def _input(given: object, what: str, fields: frozenset) -> dict | None:
    """One input with where it is from, or None where nobody has it."""
    if given is None:
        return None
    given = only(given, fields | {"source"}, fields | {"source"}, what)
    return {**given, "source": text_of(given["source"], f"the source of {what}", 300)}


def _times(said: dict, now) -> dict:
    from mythos_core.action_assurance.containment import ContainmentError

    instants, held = only(said.get("instants", {}), frozenset(INSTANTS), frozenset(), "the instants"), {}
    for name in INSTANTS:
        held[name] = _input(instants.get(name), name, frozenset({"at"}))
        if held[name] is not None:
            at = own_incidents._moment(held[name]["at"], name, now)
            if at is None:
                raise RecordRefused("moment_malformed", f"{name} is null where nobody knows when it was")
            held[name]["at"] = admission.spelled(parse_datetime(at))
    document = {
        "instants": held,
        "highest_rate": _input(said.get("highest_rate"), "highest_rate", frozenset({"actions", "per_seconds"})),
        "already_queued": _input(said.get("already_queued"), "already_queued", frozenset({"count"}))}
    try:
        _measured(document)
    except ContainmentError as exc:
        raise RecordRefused("document_malformed", str(exc)) from None
    return document


def record(deployment, body: object, *, by) -> IncidentRecordEntry:
    """Record ``by``'s next version of one part of one incident."""
    body, now = only(body, _BODY, frozenset({"subject", "part", "document"}), "a part of an incident"), timezone.now()
    part, action, subject = body["part"], body.get("action"), attribution.subject_of(deployment, body["subject"])
    if not isinstance(part, str) or part not in PARTS:
        raise RecordRefused("part_unknown", f"a part is one of {', '.join(PARTS)}")
    if (part == VERDICTS) != (isinstance(action, str) and 0 < len(action) <= 200) or (part != VERDICTS and action is not None):
        raise RecordRefused("action_malformed", f"{VERDICTS} name the one action they are on, and nothing else names one")
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    of = {**subject, "part": part, "action_ref": action or ""}
    head = IncidentRecordEntry.objects.filter(deployment_id=deployment.pk, **of).order_by("-version").first()
    if head is not None:
        head.deployment = deployment
    if head is not None and body.get("supersedes") != head.content_digest:
        raise RecordRefused("supersedes_not_head", f"supersedes is the digest of the newest version, {head.version}")
    fields = frozenset(_ENTRY[part])
    said = only(body["document"], fields, frozenset() if head is None else fields,
                _WHAT[part] if head is None else f"{_WHAT[part]} that replaces another")
    if part == RECORD:
        document = _record(deployment, subject, said, head, why, now)
    elif part == VERDICTS:
        document = _verdicts(deployment, subject, said, head, action, now)
    else:
        document = _times(said, now)
    return versions.append(
        IncidentRecordEntry, deployment, of, {"document": document}, what=f"the {part} of this incident", why=why,
        supersedes=body.get("supersedes"), digest=digest, by=by, now=now)


# ----------------------------------------------------------------------------- reading


def _measured(document: dict):
    """The core's stages and its upper estimate, from the times as recorded."""
    from mythos_core.action_assurance import containment as ct

    at = {name: None if one is None else one["at"] for name, one in document["instants"].items()}
    line = ct.ResponseTimeline(
        signal_at=at["signal"], alert_at=at["alert"], decision_at=at["decision"],
        local_restriction_at=at["local_restriction"], provider_refusal_at=at["provider_refusal"])
    rate, queued = document["highest_rate"], document["already_queued"]
    return line, ct.estimate_exposure(
        None if rate is None else ct.ActionRate(rate["actions"], rate["per_seconds"]), line.open_window_microseconds,
        None if queued is None else queued["count"])


def lasted(microseconds: int | None) -> str:
    """A length of time in words, to the microsecond, or "not known"."""
    if microseconds is None:
        return "not known"
    minutes, rest = divmod(microseconds, 60_000_000)
    hours, minutes = divmod(minutes, 60)
    said = [f"{hours} h"] if hours else []
    said += [f"{minutes} min"] if minutes else []
    if rest or not said:
        whole, part = divmod(rest, 1_000_000)
        said.append(f"{whole}" + (f".{part:06d}".rstrip("0") if part else "") + " s")
    return " ".join(said)


def _why_not(missing, out_of_order) -> str | None:
    said = [f"nobody has the moment of {', '.join(INSTANTS[one] for one in missing)}"] if missing else []
    if out_of_order:
        said.append(f"the moments contradict each other: {', '.join(INSTANTS[one] for one in out_of_order)}")
    return "; ".join(said) or None


def _times_read(row: IncidentRecordEntry | None) -> dict:
    readable = row is not None and versions.intact(row, digest)
    document = row.document if readable else {"instants": dict.fromkeys(INSTANTS), "highest_rate": None, "already_queued": None}
    line, exposure = _measured(document)
    most, window = exposure.upper_estimate, line.open_window_microseconds
    if most is None:
        says = f"What could still have happened meanwhile: not known. Missing: {', '.join(INPUTS[one] for one in exposure.missing)}."
    else:
        rate = document["highest_rate"]
        says = (f"At most {most} could still have gone through meanwhile: {rate['actions']} in every {rate['per_seconds']} s, "
                f"for {lasted(window)}, and {exposure.already_queued} already queued. {UPPER}")
    return {
        "because": None if readable else NOBODY if row is None else UNREADABLE,
        "instants": [{"instant": name, "is": said, **(document["instants"][name] or {"at": None, "source": None})}
                     for name, said in INSTANTS.items()],
        "stages": [{"stage": one.stage, "is": STAGES[one.stage], "microseconds": one.microseconds, "reads": lasted(one.microseconds),
                    "because": _why_not(one.missing, one.out_of_order)} for one in line.stages],
        "open_window": {"microseconds": window, "reads": lasted(window)},
        "exposure": {"upper_estimate": most, "highest_rate": document["highest_rate"], "already_queued": document["already_queued"],
                     "missing": list(exposure.missing), "says": says},
        "word": word(row),
    }


def word(row) -> dict | None:
    """Whose word a version is, and what the next one has to name."""
    return None if row is None else {
        "digest": row.content_digest, "version": row.version, "why": row.why or None, "by": row.by_name, "at": row.at.isoformat()}


def _core_read(row: IncidentRecordEntry | None, sentences) -> tuple[dict | None, list[str], str | None]:
    """The document of ``row``, the core's sentences on it, and why there are none."""
    from mythos_core.record_fields import RecordRefused as CoreRefused

    if row is None:
        return None, [], NOBODY
    try:
        if versions.intact(row, digest):
            return row.document, list(sentences(row.document)), None
    except CoreRefused:
        pass
    return None, [], UNREADABLE


def _record_read(row: IncidentRecordEntry | None) -> dict:
    from mythos_core import incident_record as ir

    document, sentences, because = _core_read(row, ir.incident_sentences)
    unanswered = {name: ir.not_judged(name) for name in QUESTIONS}
    judged = unanswered if document is None else {"happened": document["happened"], "who": document["who"], **document["effect"]}
    return {
        "document": document, "sentences": sentences, "because": because, "word": word(row),
        "not_known": [name for name in QUESTIONS if judged[name]["answer"] == ir.UNKNOWN],
        #: Each question as nobody has answered it: what a form starts from.
        "unanswered": unanswered,
    }


def _verdicts_read(row: IncidentRecordEntry) -> dict:
    from mythos_core import action_verdicts as av

    document, sentences, because = _core_read(row, av.verdict_sentences)
    return {
        "action": row.action_ref, "document": document, "sentences": sentences, "because": because, "word": word(row),
        "not_known": list(av.VERDICTS if document is None else av.not_stated(document)),
        "to_look_at": [] if document is None else [{"code": code, "says": av.TO_LOOK_AT[code]} for code in av.to_look_at(document)],
    }


def _without_a_label(deployment, subject: dict) -> list[dict]:
    """The count of people on record of this incident, which carries no label."""
    if subject["subject_kind"] != attribution.FINDING:
        return []
    row = PeopleCount.objects.filter(
        deployment_id=deployment.pk, finding_ref=subject["subject_ref"]).order_by("-version").first()
    people = row.document.get("people") if row is not None and isinstance(row.document, dict) else None
    return [] if not isinstance(people, dict) else [{
        "what": "people affected", "at_least": people.get("at_least"), "at_most": people.get("at_most"), "label": "not known",
        "because": NO_LABEL, "digest": row.content_digest}]


def _beside(deployment, subject: dict, *, names: bool) -> dict:
    """What the lists that were here before say of the same incident, each in its own words."""
    from assurance.models import Finding

    from . import incident_keys, recovery_reads

    steps = attribution.read(deployment, subject, names=names)["steps"]
    out = {"title": "not known", "stages": None, "recovery": None,
           # Whether the keys it was about are ended, which only their issuer's refusals over half an hour say.
           "keys": incident_keys.counts(deployment, subject),
           "who_was_behind_it": [{"step": one["step"], "reads": one["reads"], "value": one["value"]} for one in steps]}
    if subject["subject_kind"] == attribution.OWN_INCIDENT:
        for ours in own_incidents.serve(deployment, [subject["subject_ref"]]):
            out.update(title=ours["title"], stages=[
                {"stage": one["stage"], "is": one["is"], "reads": one["reads"]} for one in ours["stages"]])
        return out
    finding = Finding.objects.filter(deployment_id=deployment.pk, uuid=subject["subject_ref"]).first()
    if finding is not None:
        [way] = recovery_reads.serve(deployment, [finding])
        out.update(title=finding.title, recovery={
            "headline": way["headline"], "service": way["service"]["reads"], "remote_control": way["remote_control"]["reads"]})
    return out


def read(deployment, subject: dict, *, names: bool) -> dict:
    """One incident as it reads now. ``names`` is whether the reader may be told a person's name."""
    newest: dict = {}
    for row in IncidentRecordEntry.objects.filter(deployment_id=deployment.pk, **subject).order_by("version"):
        row.deployment = deployment
        newest[row.part, row.action_ref] = row
    actions = [row for (part, _), row in newest.items() if part == VERDICTS]
    return {
        "subject": {"kind": subject["subject_kind"], "ref": subject["subject_ref"]}, "is": APART,
        "record": _record_read(newest.get((RECORD, ""))),
        "actions": [_verdicts_read(row) for row in actions[:MAX_ACTIONS]], "action_count": len(actions),
        "times": _times_read(newest.get((TIMES, ""))), "figures_without_a_label": _without_a_label(deployment, subject),
        "beside": _beside(deployment, subject, names=names),
    }


def page(deployment, subject: dict | None, *, names: bool, offset: int, page_size: int) -> dict:
    """The incident asked for, or those of which a part is on record, the newest first."""
    subjects = [subject] if subject is not None else [
        {"subject_kind": one["subject_kind"], "subject_ref": one["subject_ref"]} for one in
        IncidentRecordEntry.objects.filter(deployment_id=deployment.pk).order_by()
        .values("subject_kind", "subject_ref").annotate(last=Max("id")).order_by("-last")]
    shown = subjects[offset : offset + page_size]
    return {"is": APART, "total": len(subjects), "offset": offset, "page_size": page_size,
            "incidents": [read(deployment, one, names=names) for one in shown]}


def text(read: dict) -> str:
    """One incident as a page of plain text."""
    beside, held, times = read["beside"], read["record"], read["times"]
    sentence = own_incidents._sentence
    lines = [beside["title"], "=" * len(beside["title"]), "", read["is"], "", "The three judgments", ""]
    lines += [f"  {one}" for one in held["sentences"]] or [
        f"  What happened, who did it, what was reached and what was done: not known. {sentence(held['because'])}"]
    if held["word"] is not None and held["word"]["why"]:
        lines += ["", f"  Why version {held['word']['version']} is as it is: {sentence(held['word']['why'])}"]
    lines += [f"  Figure: {one['what']}, {one['at_least']} to {one['at_most']}. How it is known: not known."
              for one in read["figures_without_a_label"]]
    lines += ["", f"The actions in it, with four verdicts each: {read['action_count'] or 'none on record'}", ""]
    for one in read["actions"]:
        lines += [f"  {one['action']}", *(f"    {said}" for said in one["sentences"] or [f"Not known. {sentence(one['because'])}"])]
        lines += [f"    To look at: {found['says']}." for found in one["to_look_at"]]
    lines += ["", "How long each step of the response took", ""]
    lines += [f"  {one['is']}: {one['reads']}" + (f" ({one['because']})" if one["because"] else "") for one in times["stages"]]
    lines += [f"  From the first signal to the other side refusing: {times['open_window']['reads']}", "", f"  {times['exposure']['says']}"]
    lines += ["", "The keys in it", "", f"  {beside['keys']['says']}"]
    if beside["stages"] is not None:
        lines += ["", "How far it went, as said of an incident in our own products", ""]
        lines += [f"  {one['is']}: {one['reads']}" for one in beside["stages"]]
    if beside["recovery"] is not None:
        lines += ["", "The way back to service, as recorded there", "", f"  {beside['recovery']['headline']}"]
    return "\n".join(lines).rstrip() + "\n"
