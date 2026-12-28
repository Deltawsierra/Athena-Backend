"""Who was behind an incident, in five steps: an address, an account, a tool, a group, a person.

Each step is a claim of its own with the evidence it needs (:data:`NEEDS`), and **no step follows
from another**: an address is not an account, an account is not whoever held it, and a tool is used
by many. So a step is recorded only with a piece of evidence for each thing it needs, and a piece
that carries another step of the same incident does not carry this one. A step nobody has shown
reads "not known", whatever the others read, and so does one whose evidence no longer stands.

**A person.** The name of a person is recorded only under a named person's yes
(:func:`say_yes`), given beforehand by somebody else than whoever records it, for a reason and
until an end. Without one it is refused, nothing is stored, and the refusal does not repeat it.
After the end the name is not served any more, and until then to an admin alone. A text typed into another field is not searched for
names: whoever records an account records its handle, not whose it is.

An incident is a finding of the deployment or one in our own products, and what is said of the one
is never served with the other.

These are claims people made. Nothing here accuses, blocks or reports anybody, and no stop, pause,
revoke or withdrawal reads it.
"""

from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from assurance.incident_scope import person_ref

from . import evidence as ev
from . import versions
from .models import AttributionEntry, AttributionYes, OwnIncidentEntry
from .recoveries import _until as until_of
from .recovery_reads import ELSEWHERE
from .refusals import RecordRefused, only
from .repair_plans import _items as items_of
from .repair_plans import _text as text_of

SCHEMA = "mythos.attribution-entry/v1"
FINDING, OWN_INCIDENT = "finding", "own_incident"
PERSON = "person"
#: Each step in order, and each thing its evidence has to be.
NEEDS: dict[str, dict[str, str]] = {
    "address": {"log_entry": "a log entry that shows the address doing this, with its time"},
    "account": {"sign_in": "a sign-in or a signed request of that account for this very act"},
    "tool": {"trace": "a trace the tool left where this was done"},
    "group": {
        "overlap": "what this act shares with earlier acts that are laid at the group",
        "publication": "who laid those earlier acts at the group, and where that is published",
    },
    "person": {
        "authority": "a statement of an authority or a court that names the person for this act",
        "other_ways": "what was looked at that speaks for somebody else, and what it showed",
    },
}
NAMED, NOT_KNOWN, WITHDRAWN = "named", "not_known", "withdrawn"
NAME_A_PERSON, HAND_OVER = "name_a_person", "hand_over"
NOBODY = "nobody has shown it"
UNREADABLE = "the word on record cannot be read: it is not as it was recorded"
FALLEN = "evidence it rests on no longer stands"
NO_YES = "no named person's yes to naming a person is in force"
FOR_AN_ADMIN = "a person is named, and the name is served to an admin alone"
NO_STEP_FOLLOWS = "Each step stands on its own evidence. None follows from the one before."
MAX_VALUE = 300
_FIELDS = frozenset({"subject", "step", "says", "value", "evidence", "why", "supersedes"})


def digest(row: AttributionEntry) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {
        "subject": [row.subject_kind, row.subject_ref], "step": row.step, "says": row.says, "value": row.value,
        "evidence": row.evidence})


def subject_of(deployment, value: object) -> dict:
    """The incident ``value`` names, as the columns of a row: one of this deployment."""
    from assurance.models import Finding

    if not isinstance(value, dict) or set(value) != {"kind", "ref"} or value["kind"] not in (FINDING, OWN_INCIDENT):
        raise RecordRefused("subject_malformed", f"subject is a kind, {FINDING} or {OWN_INCIDENT}, and its ref")
    kind, ref = value["kind"], value["ref"]
    if not isinstance(ref, str) or ev._UUID.fullmatch(ref) is None:
        raise RecordRefused("subject_malformed", "the ref of a subject is its uuid")
    rows = (Finding.objects.filter(deployment_id=deployment.pk, uuid=ref) if kind == FINDING else
            OwnIncidentEntry.objects.filter(deployment_id=deployment.pk, incident_ref=ref))
    if not rows.exists():
        raise RecordRefused("subject_unknown", "nothing of this kind with that uuid is on record for this deployment")
    return {"subject_kind": kind, "subject_ref": ref}


# ---------------------------------------------------------------------------- the yes


def yeses(deployment, subject: dict, what: str, now: datetime) -> list[AttributionYes]:
    """The yeses of one kind for one incident that are in force, the newest first."""
    return list(AttributionYes.objects.filter(
        deployment_id=deployment.pk, **subject, what=what, at__lte=now, until__gt=now).order_by("-id"))


def yes_served(row: AttributionYes) -> dict:
    return {"by": row.by_name, "at": row.at.isoformat(), "until": row.until.isoformat(), "why": row.why}


def say_yes(deployment, body: object, *, by) -> AttributionYes:
    """Record ``by``'s yes to naming a person for one incident, or to handing one package over."""
    from django.db import transaction

    from . import handoffs

    body = only(body, frozenset({"subject", "to", "package", "why", "until"}),
                frozenset({"subject", "to", "why", "until"}), "a yes")
    now, subject, package = timezone.now(), subject_of(deployment, body["subject"]), ""
    if body["to"] == HAND_OVER:
        package = handoffs.to_agree(deployment, subject, body.get("package"), by=by).content_digest
    elif body["to"] != NAME_A_PERSON:
        raise RecordRefused("word_unknown", f"a yes is to {NAME_A_PERSON} or to {HAND_OVER}")
    elif body.get("package") is not None:
        raise RecordRefused("field_unrecognised", "a yes to naming a person names no package")
    row = AttributionYes(
        deployment=deployment, **subject, what=body["to"], package=package, why=text_of(body["why"], "why"),
        until=until_of(body["until"], now), by_ref=person_ref(by.pk), by_name=by.get_username(), at=now)
    with transaction.atomic():
        row.save()
    return row


# -------------------------------------------------------------------------- recording


def _same(piece: dict) -> tuple[str, str]:
    return piece["kind"], " ".join(piece["ref"].casefold().split())


def _evidence(deployment, subject: dict, step: str, given: object) -> list[dict]:
    """The evidence of one step: at least one piece for each thing it needs, each standing now, and
    none that carries another step of the same incident."""
    out, here = [], []
    for one in items_of(given, "evidence", 1):
        if not isinstance(one, dict) or set(one) != {"needs", "kind", "ref"}:
            raise RecordRefused("evidence_malformed", "each piece of evidence says which thing it is for (needs), its kind and its ref")
        if one["needs"] not in NEEDS[step]:
            raise RecordRefused("evidence_malformed", f"{step} needs {', '.join(NEEDS[step])}")
        ref = text_of(one["ref"], "what is held elsewhere", 300) if one["kind"] == ELSEWHERE else one["ref"]
        out.append({"needs": one["needs"], "kind": one["kind"], "ref": ref})
        if one["kind"] != ELSEWHERE:
            here.append({"kind": one["kind"], "ref": ref})
    if here:
        wrong = ev.malformed(here)
        if wrong is not None:
            raise RecordRefused("evidence_malformed", f"{wrong}, or {ELSEWHERE} with a ref in words")
        named = ev.pairs_of(here)
        if set(named) - ev.standing(deployment, named):
            raise RecordRefused("evidence_unknown", "a record named here is none of this deployment's that stands now")
    missing = [f"{name} ({said})" for name, said in NEEDS[step].items() if name not in {one["needs"] for one in out}]
    if missing:
        raise RecordRefused("evidence_missing", f"to name {step} there is still needed: {'; '.join(missing)}")
    others = {_same(piece) for other, row in heads(deployment, subject).items() if other != step and row.says == NAMED
              for piece in row.evidence}
    if any(_same(piece) in others for piece in out):
        raise RecordRefused(
            "evidence_of_another_step", "a piece of this evidence carries another step of this incident. No step follows "
            "from another: show this one by itself")
    return out


def heads(deployment, subject: dict) -> dict[str, AttributionEntry]:
    rows = AttributionEntry.objects.filter(deployment_id=deployment.pk, **subject).order_by("version")
    newest = {row.step: row for row in rows}
    for row in newest.values():
        row.deployment = deployment
    return newest


def record(deployment, body: object, *, by) -> AttributionEntry:
    """Record ``by``'s word on one step of who was behind one incident."""
    body, now = only(body, _FIELDS, frozenset({"subject", "step", "says"}), "a word on who was behind it"), timezone.now()
    step, says = body["step"], body["says"]
    if not isinstance(step, str) or step not in NEEDS:
        raise RecordRefused("part_unknown", f"a step is one of {', '.join(NEEDS)}")
    if says not in (NAMED, NOT_KNOWN, WITHDRAWN):
        raise RecordRefused("word_unknown", f"a step is said to be {NAMED}, {NOT_KNOWN} or {WITHDRAWN}")
    subject = subject_of(deployment, body["subject"])
    why, value, evidence = "" if body.get("why") is None else text_of(body["why"], "why"), "", []
    if says == NAMED:
        if step == PERSON and not any(one.by_ref != person_ref(by.pk) for one in yeses(deployment, subject, NAME_A_PERSON, now)):
            raise RecordRefused(
                "yes_missing", "the name of a person is recorded only under the yes of a named person who is not the one "
                "recording it. Nothing was stored")
        value, evidence = text_of(body.get("value"), "value", MAX_VALUE), _evidence(deployment, subject, step, body.get("evidence"))
    elif body.get("value") is not None or body.get("evidence") is not None:
        raise RecordRefused("field_unrecognised", f"a step that is {says} says why, and holds no value and no evidence")
    elif not why:
        raise RecordRefused("reason_missing", f"why says what is known where a step is {says}")
    return versions.append(
        AttributionEntry, deployment, {**subject, "step": step}, {"says": says, "value": value, "evidence": evidence},
        what=step, why=why, supersedes=body.get("supersedes"), digest=digest, by=by, now=now)


# ---------------------------------------------------------------------------- reading


def _step(step: str, row: AttributionEntry | None, stands: set, named_by: list, names: bool) -> dict:
    reads, value, because, pieces = "not known", None, NOBODY, []
    if row is not None and not versions.intact(row, digest):
        because = UNREADABLE
    elif row is not None and row.says == NAMED:
        pieces = [{**one, "stands": one["kind"] == ELSEWHERE or (one["kind"], one["ref"]) in stands,
                   "looked_at_here": one["kind"] != ELSEWHERE} for one in row.evidence]
        if step == PERSON and not named_by:
            because, pieces = NO_YES, []
        elif not all(one["stands"] for one in pieces):
            because = FALLEN
        elif step == PERSON and not names:
            reads, because, pieces = NAMED, FOR_AN_ADMIN, []
        else:
            reads, value, because = NAMED, row.value, row.why
    elif row is not None:
        because = row.why
    return {
        "step": step, "needs": NEEDS[step], "reads": reads, "value": value, "because": because, "evidence": pieces,
        "word": None if row is None else {
            "digest": row.content_digest, "version": row.version, "says": row.says, "by": row.by_name, "at": row.at.isoformat()},
    }


def read(deployment, subject: dict, now: datetime | None = None, *, names: bool) -> dict:
    """The five steps of one incident, each as it reads now. ``names`` is whether the reader may be
    told the name of a person."""
    now, newest = now or timezone.now(), heads(deployment, subject)
    named = [(one["kind"], one["ref"]) for row in newest.values() for one in row.evidence if one["kind"] != ELSEWHERE]
    stands = ev.standing(deployment, named) if named else set()
    named_by = yeses(deployment, subject, NAME_A_PERSON, now)
    return {
        "subject": {"kind": subject["subject_kind"], "ref": subject["subject_ref"]}, "rule": NO_STEP_FOLLOWS,
        "steps": [_step(step, newest.get(step), stands, named_by, names) for step in NEEDS],
        "yes_to_naming_a_person": yes_served(named_by[0]) if named_by else None,
    }


def page(deployment, subject: dict | None, *, names: bool, most: int) -> dict:
    """The incident asked for, or those of which a step is on record, the newest first."""
    subjects = [subject] if subject is not None else []
    if subject is None:
        for kind, ref in AttributionEntry.objects.filter(deployment_id=deployment.pk).order_by("-id").values_list(
                "subject_kind", "subject_ref"):
            one = {"subject_kind": kind, "subject_ref": ref}
            if one not in subjects:
                subjects.append(one)
    return {"total": len(subjects), "incidents": [read(deployment, one, names=names) for one in subjects[:most]]}
