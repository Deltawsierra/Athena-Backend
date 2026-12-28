"""An incident in our own products, recorded: what it is, how far it went, what was expected to
report and what did, and which jobs were waiting.

Our gateway, an engine or a worker of ours can be attacked or fail as anything else can. What a
customer is told of that is kept here, apart from the findings about their own systems: an
incident here has a number of its own, names no finding, is counted in none, and moves no
decision.

**Eight stages, kept apart** (:data:`STAGES`): suspected, seen, attempted, done, stopped,
contained, checked, back in service. Each is said by itself, ``reached``, ``not_reached`` or
``not_known``, and none follows from another: that something was done does not say that it was
seen, and that it was stopped does not say that it was contained. What nobody has said reads "not
known".

**The last four say that something was put right.** Each is said to be reached only on evidence
that is fresh and about this very stage (:mod:`.admission`). The state the evidence is held to is
how many words are on record of the first four stages: as soon as something new is recorded of
what happened, an earlier "contained" reads "not known" until it is said again.

**What was expected to report** is a list with one of ``came``, ``did_not_come`` and ``not_known``
for each. Silence is never read as "nothing happened". **Which jobs were waiting** is a list, or
``none``, or ``not_known``.

It records what people said. It stops nothing, starts nothing and brings nothing back, and no
stop, pause, revoke or withdrawal reads it or waits for it.
"""

from __future__ import annotations

import uuid as uuids
from datetime import datetime

from django.db.models import Max
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from . import admission, versions
from .models import OwnIncidentEntry
from .refusals import RecordRefused, only
from .repair_plans import _items as items_of
from .repair_plans import _text as text_of

SCHEMA = "mythos.own-incident-entry/v1"
STAGES = {
    "suspected": "Somebody suspected it",
    "seen": "It was seen, by a person or by something of ours that watches",
    "attempted": "Something was tried against our product",
    "done": "What was tried had an effect",
    "stopped": "What was doing it was stopped",
    "contained": "It cannot reach further",
    "checked": "The parts it could have touched were looked at",
    "back_in_service": "Our product serves again",
}
HAPPENED = ("suspected", "seen", "attempted", "done")
PUT_RIGHT = ("stopped", "contained", "checked", "back_in_service")
INCIDENT, REPORTS, JOBS = "incident", "reports", "jobs"
REACHED, NOT_REACHED, NOT_KNOWN = "reached", "not_reached", "not_known"
LISTED, NONE_WAITED = "listed", "none"
WORDS = {
    INCIDENT: ("opened",), REPORTS: (LISTED, NOT_KNOWN), JOBS: (LISTED, NONE_WAITED, NOT_KNOWN),
    **dict.fromkeys(STAGES, (REACHED, NOT_REACHED, NOT_KNOWN)),
}
READS = {REACHED: "yes", NOT_REACHED: "no", NOT_KNOWN: "not known", LISTED: "listed", NONE_WAITED: "none was waiting"}
#: The parts of ours an incident can be in.
OURS = {
    "gateway": "the gateway in front of this service", "backend": "this service", "engine": "an engine",
    "worker": "a worker", "console": "the console", "collector": "a collector", "signing_key": "a signing key",
    "library": "a library of ours", "other": "another part of ours",
}
CAME, DID_NOT_COME = "came", "did_not_come"
JOB_STATES = ("waiting", "done_since", "lost", NOT_KNOWN)
NOBODY = "nobody has said so"
UNREADABLE = "the word on record cannot be read: it is not as it was recorded"
MOVED = "something was recorded since of what happened, and nobody has looked at this again"
APART = ("An incident in our own products. It is no finding about your systems, is counted in none, and changes no "
         "recommendation.")
MAX_WITNESSES = 10
_FIELDS = frozenset({"incident", "part", "says", "why", "supersedes", "document"})


def digest(row: OwnIncidentEntry) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {
        "incident": row.incident_ref, "part": row.part, "says": row.says, "document": row.document})


def operation(ref: str, stage: str) -> str:
    """The name evidence for one stage of one incident carries."""
    return f"own-incident:{ref}:{stage}"


def generation(deployment, ref: str) -> int:
    """How many words are on record of what happened: the state evidence for the rest is held to."""
    return OwnIncidentEntry.objects.filter(deployment_id=deployment.pk, incident_ref=ref, part__in=HAPPENED).count()


# --------------------------------------------------------------------------- recording


def _exactly(value: object, what: str, fields: tuple[str, ...]) -> dict:
    if not isinstance(value, dict) or set(value) != set(fields):
        raise RecordRefused("document_malformed", f"{what} has exactly {', '.join(fields)}")
    return value


def _one_of(value: object, what: str, words) -> str:
    if not isinstance(value, str) or value not in words:
        raise RecordRefused("word_unknown", f"{what} is one of {', '.join(words)}")
    return value


def _moment(value: object, what: str, now: datetime) -> str | None:
    """``value`` as a moment that has come, or None for one nobody knows."""
    if value is None:
        return None
    try:
        at = parse_datetime(value) if isinstance(value, str) else None
    except ValueError:
        at = None
    if at is None or timezone.is_naive(at) or at > now:
        raise RecordRefused("moment_malformed", f"{what} is a moment that has come, with its time zone, or null: not known")
    return at.isoformat()


def _stage(ref: str, stage: str, given: object, seen_state: int, now: datetime) -> dict:
    given = _exactly(given, "a stage that was reached", ("what", "at", "evidence"))
    judged = []
    for one in items_of(given["evidence"], "evidence", 0)[:MAX_WITNESSES + 1]:
        _exactly(one, "each of evidence", ("what", *admission.FIELDS))
        witness = {name: one[name] for name in admission.FIELDS}
        came = admission.held_to(witness, operation=operation(ref, stage), generation=seen_state, now=now)
        if not all(value is None or isinstance(value, (str, int)) for value in witness.values()) or len(str(witness)) > 600:
            raise RecordRefused("document_malformed", "a piece of evidence holds short texts, a number and a yes or no")
        judged.append({"what": text_of(one["what"], "what a piece of evidence is", 300), **witness, **came})
    if len(judged) > MAX_WITNESSES:
        raise RecordRefused("list_malformed", f"evidence is a list of at most {MAX_WITNESSES}")
    if stage in PUT_RIGHT:
        admission.carries(judged, f"that it was {stage.replace('_', ' ')}")
    return {"what": text_of(given["what"], "what"), "at": _moment(given["at"], "at", now), "evidence": judged,
            "generation": seen_state}


def _reports(given: object, now: datetime) -> dict:
    out = []
    for one in items_of(_exactly(given, "what was expected to report", ("expected",))["expected"], "expected", 1):
        _exactly(one, "each of expected", ("who", "what", "came", "at"))
        came = _one_of(one["came"], "came", (CAME, DID_NOT_COME, NOT_KNOWN))
        at = _moment(one["at"], "at", now)
        if at is not None and came != CAME:
            raise RecordRefused("document_malformed", "only a report that came has a moment it came at")
        out.append({"who": text_of(one["who"], "who", 200), "what": text_of(one["what"], "what", 300), "came": came, "at": at})
    return {"expected": out}


def _jobs(given: object, now: datetime) -> dict:
    out = []
    for one in items_of(_exactly(given, "the jobs that were waiting", ("waiting",))["waiting"], "waiting", 1):
        _exactly(one, "each of waiting", ("what", "since", "state"))
        out.append({"what": text_of(one["what"], "what", 300), "since": _moment(one["since"], "since", now),
                    "state": _one_of(one["state"], "state", JOB_STATES)})
    return {"waiting": out}


def record(deployment, body: object, *, by) -> OwnIncidentEntry:
    """Record ``by``'s word on one part of one incident in our own products. A body that names no
    incident opens one."""
    body, now = only(body, _FIELDS, frozenset({"part", "says"}), "a word on an incident of ours"), timezone.now()
    part = _one_of(body["part"], "a part", tuple(WORDS))
    says = _one_of(body["says"], part, WORDS[part])
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    ref = body.get("incident")
    if ref is None:
        if part != INCIDENT:
            raise RecordRefused("subject_malformed", "an incident of ours is opened first, with the part incident")
        ref = str(uuids.uuid4())
    elif not isinstance(ref, str) or not OwnIncidentEntry.objects.filter(
            deployment_id=deployment.pk, incident_ref=ref[:36], part=INCIDENT).exists() or len(ref) != 36:
        raise RecordRefused("subject_unknown", "no incident in our own products is on record here under that number")
    given = body.get("document")
    if says in (NOT_REACHED, NOT_KNOWN, NONE_WAITED):
        if given is not None:
            raise RecordRefused("field_unrecognised", f"a word that {part} is {says} says why, and holds nothing else")
        if not why:
            raise RecordRefused("reason_missing", f"why says what is known where {part} is {says}")
        document = {}
    elif part == INCIDENT:
        given = _exactly(given, "an incident of ours", ("title", "ours", "name"))
        document = {"title": text_of(given["title"], "title", 200), "ours": _one_of(given["ours"], "ours", tuple(OURS)),
                    "name": text_of(given["name"], "name", 200)}
    elif part == REPORTS:
        document = _reports(given, now)
    elif part == JOBS:
        document = _jobs(given, now)
    else:
        document = _stage(ref, part, given, generation(deployment, ref), now)
    return versions.append(
        OwnIncidentEntry, deployment, {"incident_ref": ref, "part": part}, {"says": says, "document": document},
        what=part, why=why, supersedes=body.get("supersedes"), digest=digest, by=by, now=now)


# ----------------------------------------------------------------------------- reading


def _word(row: OwnIncidentEntry) -> dict:
    return {"digest": row.content_digest, "version": row.version, "says": row.says, "why": row.why, "by": row.by_name,
            "at": row.at.isoformat()}


def _stage_read(stage: str, row: OwnIncidentEntry | None, now_at: int) -> dict:
    reads, because, held = "not known", NOBODY, {}
    if row is not None and not versions.intact(row, digest):
        because = UNREADABLE
    elif row is not None:
        held = row.document
        if row.says == REACHED and stage in PUT_RIGHT and held["generation"] != now_at:
            because = MOVED
        else:
            reads, because = READS[row.says], row.why or held.get("what", "")
    return {
        "stage": stage, "is": STAGES[stage], "reads": reads, "because": because, "at": held.get("at"),
        "evidence": held.get("evidence", []), "word": None if row is None else _word(row),
    }


def _list_read(row: OwnIncidentEntry | None, name: str) -> dict:
    if row is None or not versions.intact(row, digest):
        return {"reads": "not known", "because": NOBODY if row is None else UNREADABLE, name: [], "word": None}
    return {"reads": READS[row.says], "because": row.why, name: row.document.get(name, []), "word": _word(row)}


def _read(ref: str, rows: list[OwnIncidentEntry]) -> dict:
    newest = {row.part: row for row in rows}  # oldest first, so the newest stays
    now_at = sum(1 for row in rows if row.part in HAPPENED)
    what = newest[INCIDENT].document if versions.intact(newest[INCIDENT], digest) else {}
    stages = [_stage_read(stage, newest.get(stage), now_at) for stage in STAGES]
    reads = {one["stage"]: one["reads"] for one in stages}
    reports = _list_read(newest.get(REPORTS), "expected")
    counts = {word: sum(1 for one in reports["expected"] if one["came"] == word) for word in (CAME, DID_NOT_COME, NOT_KNOWN)}
    before = [stage for stage in PUT_RIGHT[:-1] if reads[stage] != "yes"] if reads["back_in_service"] == "yes" else []
    return {
        "incident": ref, "title": what.get("title", "not known"),
        "ours": {"kind": what.get("ours"), "is": OURS.get(what.get("ours"), "not known"), "name": what.get("name", "not known")},
        "opened": _word(newest[INCIDENT]), "is": APART, "stages": stages,
        "not_known": [stage for stage in STAGES if reads[stage] == "not known"],
        #: Our product serves again and these were not said to be reached. It is shown, not held back.
        "back_in_service_without": before,
        "reports": {**reports, "came": counts[CAME], "did_not_come": counts[DID_NOT_COME], "not_known": counts[NOT_KNOWN]},
        "jobs": _list_read(newest.get(JOBS), "waiting"),
        "evidence_asks_for": {
            "operations": {stage: operation(ref, stage) for stage in PUT_RIGHT}, "generation": now_at,
            "longest_age": admission.LONGEST_AGE},
    }


def serve(deployment, refs: list[str]) -> list[dict]:
    rows: dict[str, list] = {ref: [] for ref in refs}
    for row in OwnIncidentEntry.objects.filter(deployment_id=deployment.pk, incident_ref__in=refs).order_by("id"):
        row.deployment = deployment
        rows[row.incident_ref].append(row)
    return [_read(ref, rows[ref]) for ref in refs if any(row.part == INCIDENT for row in rows[ref])]


def page(deployment, *, offset: int, page_size: int) -> dict:
    named = OwnIncidentEntry.objects.filter(deployment_id=deployment.pk, part=INCIDENT)
    refs = [one["incident_ref"] for one in named.order_by().values("incident_ref").annotate(last=Max("id")).order_by("-last")]
    shown = refs[offset : offset + page_size]
    return {"is": APART, "total": len(refs), "offset": offset, "page_size": page_size, "incidents": serve(deployment, shown)}


def _sentence(said: str) -> str:
    said = said.strip()
    return said and f"{said[0].upper()}{said[1:]}{'' if said[-1] in '.!?' else '.'}"


def stage_line(one: dict) -> str:
    when = f", at {one['at']}" if one["at"] else (", when is not known" if one["reads"] == "yes" else "")
    return f"{one['is']}: {one['reads']}{when}. {_sentence(one['because'])}".rstrip()


def report_line(one: dict) -> str:
    return f"{one['who']}, {one['what']}: {one['came'].replace('_', ' ')}{' at ' + one['at'] if one['at'] else ''}"


def job_line(one: dict) -> str:
    return f"{one['what']}, since {one['since'] or 'not known'}: {one['state'].replace('_', ' ')}"


def text(read: dict) -> str:
    """One incident as a page of plain text."""
    lines = [read["title"], "=" * len(read["title"]), "", read["is"], "",
             f"Which part of ours: {read['ours']['is']} ({read['ours']['name']})", "", "How far it went", ""]
    for one in read["stages"]:
        lines.append(f"  {stage_line(one)}")
        lines += [f"    rests on: {piece['what']} ({piece['answer'].replace('_', ' ')})" for piece in one["evidence"]]
    if read["back_in_service_without"]:
        left = ", ".join(stage.replace("_", " ") for stage in read["back_in_service_without"])
        lines += ["", f"  It serves again, and these are not said to be reached: {left}."]
    reports, jobs = read["reports"], read["jobs"]
    lines += ["", f"What was expected to report: {reports['reads']}", ""]
    if reports["expected"]:
        lines.append(f"  {reports['came']} of {len(reports['expected'])} came, {reports['did_not_come']} did not, "
                     f"{reports['not_known']} not known. What did not report does not say that nothing happened.")
    lines += [f"  {report_line(one)}" for one in reports["expected"]]
    lines += ["", f"Which jobs were waiting: {jobs['reads']}. {_sentence(jobs['because'])}".rstrip(), ""]
    lines += [f"  {job_line(one)}" for one in jobs["waiting"]]
    return "\n".join(lines).rstrip() + "\n"
