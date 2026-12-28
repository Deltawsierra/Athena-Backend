"""A list fixed, an answer recorded, and both read.

:func:`fix` and :func:`answer` are the only writers of :class:`FixedList` and
:class:`ListAnswer`. Each checks everything first, with no transaction open, and what is
left for the write is one insert in a short transaction of its own: the database's one
write lock, which a stop needs too, is held for that insert and nothing else. Neither
locks a row. Nobody types an answer to acceptance criteria: another administrator agrees to
them, and the runs answer them (:mod:`assurance.records.gate`). Nor to a list of running
copies, which what the collectors saw answers (:mod:`assurance.records.receipts`).
"""

from __future__ import annotations

import re
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.db.models import Max, OuterRef, Subquery
from django.utils import timezone

from assurance.incident_scope import person_ref

from . import acceptance as ac
from . import copies
from . import evidence as ev
from . import fixed_lists as fl
from .models import FixedList, ListAnswer
from .refusals import RecordRefused, only

#: How far ahead of this service's clock an update may say it began: clocks drift.
MAX_SKEW = timedelta(minutes=5)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def as_fixed(row: FixedList, deployment) -> fl.Fixed:
    return fl.Fixed(
        deployment=str(deployment.uuid), finding=row.finding_ref, purpose=row.purpose, key=row.key,
        version=row.version, supersedes=row.supersedes, terms=row.terms, items=row.items,
        template_version=row.template_version, content_digest=row.content_digest,
    )


# --------------------------------------------------------------------- a list fixed


def _finding(deployment, purpose: str, value: object) -> str:
    """The incident a list is for. A fraud list names one, a checklist names none."""
    if purpose != fl.FRAUD_FOLLOW_THROUGH:
        if value not in (None, ""):
            raise RecordRefused("finding_not_taken", f"a {purpose} list is the deployment's own and names no finding")
        return ""
    if not isinstance(value, str) or _UUID.fullmatch(value) is None:
        raise RecordRefused("finding_required", "a fraud_follow_through list names its incident, a finding's uuid")
    if (ev.FINDING, value) not in ev.standing(deployment, [(ev.FINDING, value)]):
        raise RecordRefused("finding_unknown", "no finding of this deployment has that uuid")
    return value


def _template(purpose: str, body: dict) -> fl.Template:
    """The template the list is of: its words are the list's, and the caller names the
    version it read."""
    template = fl.TEMPLATES.get(purpose)
    if template is None:
        raise RecordRefused(
            "template_not_set", f"the words of a {purpose} list are not set, so none can be fixed yet"
        )
    if body.get("template_version") != template.version:
        raise RecordRefused(
            "template_version_not_current", f"the words in force are version {template.version}: read them, then name it"
        )
    if "items" in body and body["items"] != [dict(item) for item in template.items]:
        raise RecordRefused("items_not_the_template", "the items of this list are the template's, word for word")
    return template


def _terms(purpose: str, body: dict) -> dict:
    """What a list of running copies says of its update. No other list has terms."""
    if purpose != fl.RUNNING_COPIES:
        if "terms" in body:
            raise RecordRefused("terms_not_taken", f"a {purpose} list has no terms")
        return {}
    terms = body.get("terms")
    refused = copies.terms_refusal(terms)
    if refused is not None:
        raise RecordRefused("terms_refused", refused)
    if copies.began(terms) > timezone.now() + MAX_SKEW:
        raise RecordRefused("terms_refused", "the update has not begun yet: began_at is when it did")
    return terms


def _words(purpose: str, body: dict) -> tuple[list[dict], str]:
    """The items the list is to hold, and the version of the template they are of: criteria
    and the copies of an update are written for one deployment, and are of none."""
    if purpose in fl.TEMPLATED:
        template = _template(purpose, body)
        return [dict(item) for item in template.items], template.version
    if "template_version" in body:
        raise RecordRefused("template_not_taken", f"a {purpose} list is written for one deployment, and is of no template")
    if purpose == fl.RUNNING_COPIES:
        refused = copies.items_refusal(body.get("items"))
        if refused is not None:
            raise RecordRefused("copies_refused", refused)
        return body["items"], ""
    refused = ac.refusal(body.get("items"))
    if refused is not None:
        raise RecordRefused("criteria_refused", refused)
    return body["items"], ""


_FIX_FIELDS = frozenset({"purpose", "key", "finding", "supersedes", "template_version", "items", "terms"})


def fix(deployment, body: object, *, by) -> FixedList:
    """Record the next version of one of ``deployment``'s lists, fixed by ``by``."""
    body = only(body, _FIX_FIELDS, frozenset({"purpose", "key"}), "a list")
    purpose, key = body["purpose"], body["key"]
    if not isinstance(purpose, str) or purpose not in fl.PURPOSES:
        raise RecordRefused("purpose_unknown", f"a list's purpose is one of {', '.join(fl.PURPOSES)}")
    if not isinstance(key, str) or fl.NAME.fullmatch(key) is None:
        raise RecordRefused("key_malformed", "a list's key is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    finding = _finding(deployment, purpose, body.get("finding"))
    items, template_version = _words(purpose, body)
    terms = _terms(purpose, body)
    head = FixedList.objects.filter(deployment_id=deployment.pk, purpose=purpose, key=key).order_by("-version").first()
    if body.get("supersedes") != (None if head is None else head.content_digest):
        raise RecordRefused(
            "supersedes_not_head",
            "this list has no version yet, so its first supersedes none" if head is None
            else f"supersedes is the content_digest of the version in force, {head.version}",
        )
    said = (finding, template_version, items, terms)
    if head is not None and (head.finding_ref, head.template_version, head.items, head.terms) == said:
        raise RecordRefused("nothing_changed", f"this is what version {head.version} already says")
    if head is not None and head.finding_ref != finding:
        raise RecordRefused("finding_moved", "a list stays with its incident: another incident's is another list")
    row = FixedList(
        deployment=deployment, finding_ref=finding, purpose=purpose, key=key,
        version=1 if head is None else head.version + 1, supersedes=None if head is None else head.content_digest,
        terms=terms, items=items, template_version=template_version, fixed_by_ref=person_ref(by.pk),
    )
    row.content_digest = fl.digest(as_fixed(row, deployment))
    refused = fl.unreadable(as_fixed(row, deployment))
    if refused is not None:
        raise RecordRefused("malformed", refused)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "another version of this list was fixed at the same moment: read it first") from None
    return row


# ----------------------------------------------------------------- an answer recorded


_ANSWER_FIELDS = frozenset({"item", "answer", "evidence", "reason"})


def _reason(said: str, given: object) -> str:
    """Why an item does not apply: one printable line, asked of that answer and of no other."""
    if said != fl.NOT_APPLICABLE:
        if given not in (None, ""):
            raise RecordRefused("reason_not_taken", "a reason is of an item that does not apply; this answer names records")
        return ""
    if not isinstance(given, str) or not given.strip():
        raise RecordRefused("reason_required", "an item that does not apply says why, in one line")
    if not given.isprintable() or len(given) > fl.MAX_REASON:
        raise RecordRefused("reason_malformed", f"a reason is one printable line of 1 to {fl.MAX_REASON} characters")
    return given


def _rests_on(deployment, fixed_list: FixedList, said: str, named: object) -> list[dict]:
    """The evidence an answer names, each a record of this deployment that stands."""
    if named in (None, []):
        if said == fl.NOT_APPLICABLE:
            return []
        raise RecordRefused(
            "evidence_required",
            "an answer names at least one record, not_checked included: the one that says why. Only an item that does "
            "not apply is answered by a reason alone",
        )
    refused = ev.malformed(named)
    if refused is not None:
        raise RecordRefused("evidence_malformed", refused)
    asked = ev.pairs(named)
    stands = ev.standing(deployment, asked)
    for kind, ref in asked:
        if (kind, ref) not in stands:
            raise RecordRefused("evidence_unknown", f"no {kind} of this deployment that stands now is {ref}")
    if said != fl.NOT_CHECKED and all(kind == ev.UNKNOWN for kind, _ref in asked):
        raise RecordRefused("evidence_answers_nothing", f"a gap says what is not known: it cannot be why an answer is {said}")
    if fixed_list.purpose == fl.FRAUD_FOLLOW_THROUGH:
        theirs = ev.of_finding(fixed_list.finding_ref, [ref for kind, ref in asked if kind == ev.EVIDENCE])
        if any(kind != ev.EVIDENCE or ref not in theirs for kind, ref in asked):
            raise RecordRefused("evidence_not_of_the_incident", "an answer of this list rests on evidence of its incident")
    return [{"kind": kind, "ref": ref} for kind, ref in asked]


def answer(deployment, fixed_list: FixedList, body: object, *, by) -> ListAnswer:
    """Record ``by``'s answer to one item of the version of a list that is in force."""
    if fixed_list.purpose in fl.COMPUTED:
        raise RecordRefused("answers_are_computed", f"nobody types an answer to a {fixed_list.purpose} list")
    body = only(body, _ANSWER_FIELDS, frozenset({"item", "answer"}), "an answer")
    why = fl.unreadable(as_fixed(fixed_list, deployment))
    if why is not None:
        raise RecordRefused("list_unreadable", f"this list cannot be read, so it cannot be answered: {why}")
    if head_versions(deployment, [fixed_list])[fixed_list.pk] != fixed_list.version:
        raise RecordRefused("list_superseded", "a later version of this list is in force: answer that one")
    if body["item"] not in [item["id"] for item in fixed_list.items]:
        raise RecordRefused("item_unknown", "this list has no such item")
    if body["answer"] not in fl.ANSWERS:
        raise RecordRefused("answer_unknown", f"an answer is one of {', '.join(fl.ANSWERS)}")
    row = ListAnswer(
        list=fixed_list, item_id=body["item"], answer=body["answer"], answered_by_ref=person_ref(by.pk),
        reason=_reason(body["answer"], body.get("reason")),
        evidence=_rests_on(deployment, fixed_list, body["answer"], body.get("evidence")),
    )
    with transaction.atomic():
        row.save()
    return row


# ---------------------------------------------------------------------------- read


def head_versions(deployment, rows: list[FixedList]) -> dict[int, int]:
    """The version in force of the list each of ``rows`` is a version of."""
    newest = (
        FixedList.objects.filter(deployment_id=deployment.pk, purpose=OuterRef("purpose"), key=OuterRef("key"))
        .order_by("-version").values("version")[:1]
    )
    return dict(
        FixedList.objects.filter(pk__in=[row.pk for row in rows]).annotate(head=Subquery(newest)).values_list("pk", "head")
    )


def readings(deployment, rows: list[FixedList]) -> dict[int, dict]:
    """The reading of each of ``rows``, by its key, in a fixed number of queries and those
    its evidence takes. Criteria and running copies are only outlined: what the runs and the
    collectors say of them (:func:`assurance.records.gate.reading`,
    :func:`assurance.records.receipts.reading`) is read one version at a time."""
    from . import gate, receipts

    computed = gate.outlines(deployment, [row for row in rows if row.purpose == fl.ACCEPTANCE_CRITERIA])
    computed |= receipts.outlines(deployment, [row for row in rows if row.purpose == fl.RUNNING_COPIES])
    rows = [row for row in rows if row.pk not in computed]
    latest = (
        ListAnswer.objects.filter(list_id__in=[row.pk for row in rows])
        .order_by().values("list_id", "item_id").annotate(last=Max("id")).values_list("last", flat=True)
    )
    recorded = list(ListAnswer.objects.filter(pk__in=list(latest)).order_by("id"))
    stands = ev.standing(deployment, {pair for one in recorded for pair in ev.pairs(one.evidence)})
    answers: dict[int, list[fl.Answer]] = {}
    for one in recorded:
        named = ev.pairs(one.evidence)
        answers.setdefault(one.list_id, []).append(
            fl.Answer(
                item=one.item_id, answer=one.answer, evidence=one.evidence if named else [], reason=one.reason,
                stands=bool(named) and all(pair in stands for pair in named),
                by=one.answered_by_ref, at=one.answered_at.isoformat(),
            )
        )
    return computed | {row.pk: fl.read(as_fixed(row, deployment), answers.get(row.pk, ())) for row in rows}


def served(row: FixedList, reading: dict, in_force: int) -> dict:
    return {
        "uuid": str(row.uuid), "purpose": row.purpose, "key": row.key, "version": row.version,
        "in_force": row.version == in_force, "finding": row.finding_ref or None, "supersedes": row.supersedes,
        "template_version": row.template_version or None, "terms": row.terms,
        "content_digest": row.content_digest, "fixed_at": row.fixed_at.isoformat(), "fixed_by": row.fixed_by_ref,
        "reading": reading,
    }


def page(deployment, *, purpose: str | None, key: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s lists, every version, the newest first."""
    rows = FixedList.objects.filter(deployment_id=deployment.pk)
    if purpose is not None:
        rows = rows.filter(purpose=purpose)
    if key is not None:
        rows = rows.filter(key=key)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    heads, read = head_versions(deployment, shown), readings(deployment, shown)
    return {
        "deployment": str(deployment.uuid),
        "templates": fl.templates(),
        "fixed_lists": [served(row, read[row.pk], heads[row.pk]) for row in shown],
        "fixed_list_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


def answers_page(deployment, fixed_list: FixedList, *, offset: int, page_size: int) -> dict:
    """One version's reading, and every answer recorded to it, the newest first."""
    from . import gate, receipts

    computed = {fl.ACCEPTANCE_CRITERIA: gate.reading, fl.RUNNING_COPIES: receipts.reading}.get(fixed_list.purpose)
    read = computed(deployment, fixed_list) if computed else readings(deployment, [fixed_list])[fixed_list.pk]
    rows = ListAnswer.objects.filter(list_id=fixed_list.pk)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "list": served(fixed_list, read, head_versions(deployment, [fixed_list])[fixed_list.pk]),
        "answers": [
            {
                "uuid": str(row.uuid), "item": row.item_id, "answer": row.answer, "evidence": row.evidence,
                "reason": row.reason or None,
                "answered_at": row.answered_at.isoformat(), "answered_by": row.answered_by_ref,
            }
            for row in shown
        ],
        "answer_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


NONE_DECLARED = "no follow-through was declared for this incident"


def follow_through(deployment, findings) -> dict[str, dict]:
    """The follow-through of each incident of ``findings`` (their uuids), by uuid: the version
    in force of every list fixed for it, each with its counts and the lines nobody has
    answered. An incident with no list says that none was declared, which is not "done"."""
    refs = [str(ref) for ref in findings]
    heads: dict[str, FixedList] = {}
    for row in FixedList.objects.filter(
        deployment_id=deployment.pk, purpose=fl.FRAUD_FOLLOW_THROUGH, finding_ref__in=refs
    ).order_by("key", "-version"):
        heads.setdefault(row.key, row)
    read = readings(deployment, list(heads.values())) if heads else {}
    out = {ref: {"declared": False, "reads": NONE_DECLARED, "lists": []} for ref in refs}
    for row in heads.values():
        reading = read[row.pk]
        told = out[row.finding_ref]
        told["declared"], told["reads"] = True, None
        told["lists"].append({
            "uuid": str(row.uuid), "key": row.key, "version": row.version, "readable": reading["readable"],
            "reads": reading["reads"], **{answer: reading[answer] for answer in fl.ANSWERS},
            "unanswered": fl.unanswered(reading),
        })
    return out


def open_lines(told: dict) -> str | None:
    """What of an incident's :func:`follow_through` keeps it from being accepted, in words
    that name each line; None when nothing does. A list that cannot be read is not answered."""
    said = []
    for one in told["lists"]:
        if one["unanswered"] is None:
            said.append(f"the list {one['key']} cannot be read")
        elif one["unanswered"]:
            lines = "; ".join(f"{line['id']} ({line['text']})" for line in one["unanswered"])
            said.append(f"the list {one['key']} has {len(one['unanswered'])} with no answer: {lines}")
    return ". ".join(said) or None
