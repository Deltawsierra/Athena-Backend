"""What is handed to police or to an insurer about one incident: put together, agreed, then read out.

**A package** is made of the things on record of one incident (:func:`offered`): what it is, how far
it went, what reported, which jobs waited, and each of the five steps of who was behind it. Whoever
puts it together names what goes in. Everything else that is on record is listed as left out, with
the reason that person gave, and everything not on record is listed as "not known". Nothing is left
out in silence.

**A yes.** The package is fixed with its digest when it is put together, and is served to nobody
until a named person, not the one who put it together, has said yes to exactly that digest, for a
reason and until an end (:func:`assurance.records.attribution.say_yes`). A package that names a
person needs the yes to naming one as well, and is served only while both are in force.

It is not sent from here to anybody: it is read out by a person, who hands it over. It is what this
service has on record, not the whole of what happened, and it says so. No stop, pause, revoke or
withdrawal reads it.
"""

from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from assurance.incident_scope import person_ref

from . import attribution as at
from . import own_incidents as own
from .models import AttributionYes, HandoffPackage
from .recovery_reads import ELSEWHERE
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.handoff-package/v1"
RECIPIENTS = {"police": "Police", "insurer": "An insurer"}
NOT_ON_RECORD = "not known, nothing is on record of it"
SAYS_NOT_ALL = "This is what is on record in this service. It is not the whole of what happened."
WAITS = "it waits for the yes of a named person who did not put it together"
MAX_SHOWN = 50
_ITEMS = {
    "incident": "what the incident is", "stages": "how far it went", "reports": "what was expected to report, and what did",
    "jobs": "which jobs were waiting", "address": "the address", "account": "the account", "tool": "the tool",
    "group": "the group", "person": "the name of a person",
}


def offered(deployment, subject: dict, now: datetime) -> dict[str, object]:
    """Each thing a package on this incident could hold, and its content; None where nothing is on
    record of it."""
    from assurance.models import Finding

    out: dict[str, object] = {}
    if subject["subject_kind"] == at.FINDING:
        finding = Finding.objects.get(deployment_id=deployment.pk, uuid=subject["subject_ref"])
        out["incident"] = {"title": finding.title, "severity": finding.severity, "on_record_since": finding.created_at.isoformat()}
    else:
        [read] = own.serve(deployment, [subject["subject_ref"]])
        out["incident"] = {"title": read["title"], "ours": read["ours"], "is": read["is"]}
        out["stages"] = [{name: one[name] for name in ("stage", "is", "reads", "because", "at")} for one in read["stages"]]
        for name, field in (("reports", "expected"), ("jobs", "waiting")):
            listed = read[name]
            out[name] = None if listed["reads"] == "not known" else {"reads": listed["reads"], field: listed[field]}
    for one in at.read(deployment, subject, now, names=True)["steps"]:
        out[one["step"]] = None if one["reads"] != at.NAMED else {
            "named": one["value"], "because": one["because"],
            "evidence": [{name: piece[name] for name in ("needs", "kind", "ref")} for piece in one["evidence"]]}
    return out


def digest(row: HandoffPackage) -> str:
    from assurance.closure_evidence import canonical_digest

    return canonical_digest({
        "schema": SCHEMA, "deployment": str(row.deployment.uuid), "package": str(row.uuid),
        "subject": [row.subject_kind, row.subject_ref], "recipient": row.recipient, "document": row.document,
        "by": [row.by_ref, row.by_name], "at": row.at.isoformat()})


def record(deployment, body: object, *, by) -> HandoffPackage:
    """Put a package together. It is served to nobody yet."""
    from django.db import transaction

    fields = frozenset({"subject", "to", "to_name", "holds", "left_out"})
    body, now = only(body, fields, fields, "a package"), timezone.now()
    subject = at.subject_of(deployment, body["subject"])
    if not isinstance(body["to"], str) or body["to"] not in RECIPIENTS:
        raise RecordRefused("word_unknown", f"a package is for {' or '.join(RECIPIENTS)}")
    holds, left = body["holds"], body["left_out"]
    things = offered(deployment, subject, now)
    if not isinstance(holds, list) or not holds or not all(isinstance(one, str) for one in holds) or len(set(holds)) != len(holds):
        raise RecordRefused("list_malformed", f"holds names each thing that goes in once, of {', '.join(things)}")
    if not isinstance(left, dict) or (set(holds) | set(left)) - set(things) or set(holds) & set(left):
        raise RecordRefused("list_malformed", f"left_out says why for each thing that stays out, of {', '.join(things)}")
    nothing = sorted(name for name in holds if things[name] is None)
    if nothing:
        raise RecordRefused("nothing_on_record", f"nothing that stands is on record of {', '.join(nothing)}, so it cannot go in")
    silent = [name for name, content in things.items() if content is not None and name not in holds and name not in left]
    if silent:
        raise RecordRefused("left_out_in_silence", f"left_out has to say why these stay out: {', '.join(silent)}")
    row = HandoffPackage(
        deployment=deployment, **subject, recipient=body["to"], by_ref=person_ref(by.pk), by_name=by.get_username(), at=now,
        document={
            "to_name": text_of(body["to_name"], "to_name", 200), "says": SAYS_NOT_ALL,
            "holds": [{"what": name, "is": _ITEMS[name], "content": things[name]} for name in things if name in holds],
            "left_out": [
                {"what": name, "is": _ITEMS[name],
                 "why": NOT_ON_RECORD if things[name] is None else text_of(left[name], f"why {name} is left out")}
                for name in things if name not in holds]})
    row.content_digest = digest(row)
    with transaction.atomic():
        row.save()
    return row


def to_agree(deployment, subject: dict, given: object, *, by) -> HandoffPackage:
    """The package a yes names by its digest: of this incident, as recorded, and not ``by``'s own."""
    row = None
    if isinstance(given, str) and len(given) <= 71:
        row = HandoffPackage.objects.filter(deployment_id=deployment.pk, **subject, content_digest=given).first()
    if row is None or not _intact(deployment, row):
        raise RecordRefused("subject_unknown", "package is the digest of a package on this incident")
    if row.by_ref == person_ref(by.pk):
        raise RecordRefused("agreed_by_the_writer", "whoever put a package together does not say yes to it")
    return row


def _intact(deployment, row: HandoffPackage) -> bool:
    row.deployment = deployment
    try:
        return digest(row) == row.content_digest
    except (TypeError, ValueError):
        return False


def _waits_for(deployment, row: HandoffPackage, now: datetime) -> tuple[str | None, AttributionYes | None]:
    """Why this package is not served now, or None and the yes it is served under."""
    subject = {"subject_kind": row.subject_kind, "subject_ref": row.subject_ref}
    if not _intact(deployment, row):
        return "it cannot be read: it is not as it was put together", None
    agreed = next((one for one in at.yeses(deployment, subject, at.HAND_OVER, now) if one.package == row.content_digest), None)
    if agreed is None:
        return WAITS, None
    if any(one["what"] == at.PERSON for one in row.document["holds"]) and not at.yeses(deployment, subject, at.NAME_A_PERSON, now):
        return f"it names a person, and {at.NO_YES}", None
    return None, agreed


def served(deployment, row: HandoffPackage, now: datetime | None = None) -> dict:
    """A package as the list shows it: what is in it and what is not, without the content."""
    waits, agreed = _waits_for(deployment, row, now or timezone.now())
    return {
        "package": str(row.uuid), "digest": row.content_digest, "subject": {"kind": row.subject_kind, "ref": row.subject_ref},
        "to": row.recipient, "to_name": row.document["to_name"],
        "holds": [{name: one[name] for name in ("what", "is")} for one in row.document["holds"]],
        "left_out": row.document["left_out"], "put_together_by": row.by_name, "at": row.at.isoformat(),
        "may_be_handed_over": waits is None, "waits_for": waits, "yes": None if agreed is None else at.yes_served(agreed),
    }


def page(deployment, subject: dict | None) -> dict:
    now, rows = timezone.now(), HandoffPackage.objects.filter(deployment_id=deployment.pk, **(subject or {}))
    return {"total": rows.count(), "packages": [served(deployment, row, now) for row in rows.order_by("-id")[:MAX_SHOWN]]}


def _lines(what: str, content) -> list[str]:
    """One thing a package holds, as lines of plain text."""
    if what == "stages":
        return [own.stage_line(one) for one in content]
    if what == "reports":
        return [own.report_line(one) for one in content["expected"]]
    if what == "jobs":
        return [own.job_line(one) for one in content["waiting"]] or [content["reads"]]
    if what == "incident" and "ours" in content:
        return [content["title"], f"Which part: {content['ours']['is']} ({content['ours']['name']})", content["is"]]
    if what == "incident":
        return [content["title"], f"Severity: {content['severity']}", f"On record since {content['on_record_since']}"]
    said = [content["named"], *([content["because"]] if content["because"] else [])]
    return said + [f"Shown by {at.NEEDS[what][one['needs']]}: " + (
        one["ref"] if one["kind"] == ELSEWHERE else f"{one['kind']} {one['ref']}") for one in content["evidence"]]


def text(deployment, row: HandoffPackage) -> str:
    """The package as a page of plain text. Refused while its yes is missing."""
    now = timezone.now()
    waits, agreed = _waits_for(deployment, row, now)
    if waits is not None:
        raise RecordRefused("yes_missing", f"this package is not handed over: {waits}")
    lines = [f"For {RECIPIENTS[row.recipient].lower()}: {row.document['to_name']}", "", row.document["says"], ""]
    for one in row.document["holds"]:
        lines += [f"{one['is'].capitalize()}", *(f"  {line}" for line in _lines(one["what"], one["content"])), ""]
    lines += ["Left out", *(f"  {one['is']}: {one['why']}" for one in row.document["left_out"])]
    lines += ["", f"Put together by {row.by_name} at {row.at.isoformat()}.",
              f"{agreed.by_name} said yes at {agreed.at.isoformat()}, until {agreed.until.isoformat()}: {agreed.why}",
              f"Digest of the package: {row.content_digest}"]
    return "\n".join(lines) + "\n"
