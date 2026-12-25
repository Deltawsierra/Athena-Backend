"""A list fixed, an answer recorded, and both read.

:func:`fix` and :func:`answer` are the only writers of :class:`FixedList` and
:class:`ListAnswer`. Each checks everything first, with no transaction open, and what is
left for the write is one insert in a short transaction of its own: the database's one
write lock, which a stop needs too, is held for that insert and nothing else. Neither
locks a row.
"""

from __future__ import annotations

import re

from django.db import IntegrityError, transaction
from django.db.models import Max, OuterRef, Subquery

from assurance.incident_scope import person_ref

from . import evidence as ev
from . import fixed_lists as fl
from .models import FixedList, ListAnswer

#: This module's own refusals that are not the body's fault, and what each is answered
#: with. Every other is a 400.
STATUS = {
    "template_not_set": 409,
    "template_version_not_current": 409,
    "purpose_not_open": 409,
    "supersedes_not_head": 409,
    "nothing_changed": 409,
    "raced": 409,
    "answers_are_computed": 409,
    "list_superseded": 409,
    "list_unreadable": 409,
}

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class ListRefused(ValueError):
    """A list or an answer that was refused, with nothing recorded, and why."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.status = STATUS.get(code, 400)


def _only(body: object, allowed: frozenset, required: frozenset, what: str) -> dict:
    if not isinstance(body, dict):
        raise ListRefused("malformed", f"{what} is posted as one object")
    unknown = sorted(str(name)[:60] for name in body if name not in allowed)
    if unknown:
        raise ListRefused("field_unrecognised", f"{what} takes {', '.join(sorted(allowed))}; not {', '.join(unknown[:5])}")
    missing = sorted(required - set(body))
    if missing:
        raise ListRefused("field_missing", f"{what} needs {', '.join(missing)}")
    return body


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
            raise ListRefused("finding_not_taken", f"a {purpose} list is the deployment's own and names no finding")
        return ""
    if not isinstance(value, str) or _UUID.fullmatch(value) is None:
        raise ListRefused("finding_required", "a fraud_follow_through list names its incident, a finding's uuid")
    if (ev.FINDING, value) not in ev.standing(deployment, [(ev.FINDING, value)]):
        raise ListRefused("finding_unknown", "no finding of this deployment has that uuid")
    return value


def _template(purpose: str, body: dict) -> fl.Template:
    """The template the list is of: its words are the list's, and the caller names the
    version it read."""
    template = fl.TEMPLATES.get(purpose)
    if template is None:
        raise ListRefused(
            "template_not_set", f"the words of a {purpose} list are not set, so none can be fixed yet"
        )
    if body.get("template_version") != template.version:
        raise ListRefused(
            "template_version_not_current", f"the words in force are version {template.version}: read them, then name it"
        )
    if "items" in body and body["items"] != [dict(item) for item in template.items]:
        raise ListRefused("items_not_the_template", "the items of this list are the template's, word for word")
    return template


_FIX_FIELDS = frozenset({"purpose", "key", "finding", "supersedes", "template_version", "items"})


def fix(deployment, body: object, *, by) -> FixedList:
    """Record the next version of one of ``deployment``'s lists, fixed by ``by``."""
    body = _only(body, _FIX_FIELDS, frozenset({"purpose", "key"}), "a list")
    purpose, key = body["purpose"], body["key"]
    if not isinstance(purpose, str) or purpose not in fl.PURPOSES:
        raise ListRefused("purpose_unknown", f"a list's purpose is one of {', '.join(fl.PURPOSES)}")
    if not isinstance(key, str) or fl.NAME.fullmatch(key) is None:
        raise ListRefused("key_malformed", "a list's key is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    if purpose not in fl.TEMPLATED:
        raise ListRefused("purpose_not_open", f"a {purpose} list cannot be fixed here yet")
    finding = _finding(deployment, purpose, body.get("finding"))
    template = _template(purpose, body)
    head = FixedList.objects.filter(deployment_id=deployment.pk, purpose=purpose, key=key).order_by("-version").first()
    if body.get("supersedes") != (None if head is None else head.content_digest):
        raise ListRefused(
            "supersedes_not_head",
            "this list has no version yet, so its first supersedes none" if head is None
            else f"supersedes is the content_digest of the version in force, {head.version}",
        )
    items = [dict(item) for item in template.items]
    if head is not None and (head.finding_ref, head.template_version, head.items) == (finding, template.version, items):
        raise ListRefused("nothing_changed", f"this is what version {head.version} already says")
    if head is not None and head.finding_ref != finding:
        raise ListRefused("finding_moved", "a list stays with its incident: another incident's is another list")
    row = FixedList(
        deployment=deployment, finding_ref=finding, purpose=purpose, key=key,
        version=1 if head is None else head.version + 1, supersedes=None if head is None else head.content_digest,
        terms={}, items=items, template_version=template.version, fixed_by_ref=person_ref(by.pk),
    )
    row.content_digest = fl.digest(as_fixed(row, deployment))
    refused = fl.unreadable(as_fixed(row, deployment))
    if refused is not None:
        raise ListRefused("malformed", refused)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise ListRefused("raced", "another version of this list was fixed at the same moment: read it first") from None
    return row


# ----------------------------------------------------------------- an answer recorded


_ANSWER_FIELDS = frozenset({"item", "answer", "evidence"})


def _rests_on(deployment, fixed_list: FixedList, said: str, named: object) -> list[dict]:
    """The evidence an answer names, each a record of this deployment that stands."""
    if named in (None, []):
        raise ListRefused(
            "evidence_required", "every answer names at least one record, not_checked included: the one that says why"
        )
    refused = ev.malformed(named)
    if refused is not None:
        raise ListRefused("evidence_malformed", refused)
    asked = ev.pairs(named)
    stands = ev.standing(deployment, asked)
    for kind, ref in asked:
        if (kind, ref) not in stands:
            raise ListRefused("evidence_unknown", f"no {kind} of this deployment that stands now is {ref}")
    if said != fl.NOT_CHECKED and all(kind == ev.UNKNOWN for kind, _ref in asked):
        raise ListRefused("evidence_answers_nothing", f"a gap says what is not known: it cannot be why an answer is {said}")
    if fixed_list.purpose == fl.FRAUD_FOLLOW_THROUGH:
        theirs = ev.of_finding(fixed_list.finding_ref, [ref for kind, ref in asked if kind == ev.EVIDENCE])
        if any(kind != ev.EVIDENCE or ref not in theirs for kind, ref in asked):
            raise ListRefused("evidence_not_of_the_incident", "an answer of this list rests on evidence of its incident")
    return [{"kind": kind, "ref": ref} for kind, ref in asked]


def answer(deployment, fixed_list: FixedList, body: object, *, by) -> ListAnswer:
    """Record ``by``'s answer to one item of the version of a list that is in force."""
    if fixed_list.purpose in fl.COMPUTED:
        raise ListRefused("answers_are_computed", f"nobody types an answer to a {fixed_list.purpose} list")
    body = _only(body, _ANSWER_FIELDS, frozenset({"item", "answer"}), "an answer")
    why = fl.unreadable(as_fixed(fixed_list, deployment))
    if why is not None:
        raise ListRefused("list_unreadable", f"this list cannot be read, so it cannot be answered: {why}")
    if _head_versions(deployment, [fixed_list])[fixed_list.pk] != fixed_list.version:
        raise ListRefused("list_superseded", "a later version of this list is in force: answer that one")
    if body["item"] not in [item["id"] for item in fixed_list.items]:
        raise ListRefused("item_unknown", "this list has no such item")
    if body["answer"] not in fl.ANSWERS:
        raise ListRefused("answer_unknown", f"an answer is one of {', '.join(fl.ANSWERS)}")
    row = ListAnswer(
        list=fixed_list, item_id=body["item"], answer=body["answer"], answered_by_ref=person_ref(by.pk),
        evidence=_rests_on(deployment, fixed_list, body["answer"], body.get("evidence")),
    )
    with transaction.atomic():
        row.save()
    return row


# ---------------------------------------------------------------------------- read


def _head_versions(deployment, rows: list[FixedList]) -> dict[int, int]:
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
    its evidence takes."""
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
                item=one.item_id, answer=one.answer, evidence=one.evidence if named else [],
                stands=bool(named) and all(pair in stands for pair in named),
                by=one.answered_by_ref, at=one.answered_at.isoformat(),
            )
        )
    return {row.pk: fl.read(as_fixed(row, deployment), answers.get(row.pk, ())) for row in rows}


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
    heads, read = _head_versions(deployment, shown), readings(deployment, shown)
    return {
        "deployment": str(deployment.uuid),
        "templates": fl.templates(),
        "fixed_lists": [served(row, read[row.pk], heads[row.pk]) for row in shown],
        "fixed_list_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


def answers_page(deployment, fixed_list: FixedList, *, offset: int, page_size: int) -> dict:
    """One version's reading, and every answer recorded to it, the newest first."""
    rows = ListAnswer.objects.filter(list_id=fixed_list.pk)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "list": served(
            fixed_list, readings(deployment, [fixed_list])[fixed_list.pk],
            _head_versions(deployment, [fixed_list])[fixed_list.pk],
        ),
        "answers": [
            {
                "uuid": str(row.uuid), "item": row.item_id, "answer": row.answer, "evidence": row.evidence,
                "answered_at": row.answered_at.isoformat(), "answered_by": row.answered_by_ref,
            }
            for row in shown
        ],
        "answer_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }
