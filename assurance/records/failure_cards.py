"""A card for one failure: what brings it about, what goes wrong, who mends it, and who
looks after the customer meanwhile.

:func:`record` is the only writer of :class:`FailureCard`. A card is of one finding, or of
one recorded chain outcome that says violated. A change to a card is its next revision, and
the one before it is kept. Everything is checked first, with no transaction open, and what
is left for the write is one insert.

**Two people, never one.** ``engineering_owner`` mends it and ``customer_owner`` looks after
the customer. Both are named, both have an active account when the card is recorded, and one
person is refused as both, by the database too. An account removed or switched off later
leaves its name on the card, which then says that the account is no longer active.

**What is not known is said.** What brings it about, what goes wrong, how it was noticed and
what tested it may each be missing, and read ``not recorded``. A kind nobody has settled is
``undetermined``. There is no score: one number would hide which of these is missing.

**A failure with no card is counted.** :func:`open_failures` counts the open failures of a
deployment and names those without a card. A missing card is never read as a kind.

A card moves no finding, no release decision and no recovery.
"""

from __future__ import annotations

import re

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.db.models import Max

from assurance.incident_scope import person_ref

from . import evidence as ev
from .models import FailureCard
from .refusals import RecordRefused, only

#: The kinds of failure, each in a sentence.
KINDS = {
    "authority": "It acted beyond what it was allowed to do.",
    "control": "A control did not hold.",
    "detection": "It happened, and nobody was told.",
    "evidence": "The record of it is missing or cannot be read.",
    "availability": "Ordinary work broke.",
    "recovery": "A repair, a stop or a revoke did not take effect.",
    "undetermined": "Nobody has settled what kind of failure this is.",
}
UNDETERMINED = "undetermined"
#: What a card may be of.
SUBJECTS = (ev.FINDING, ev.CHAIN_OUTCOME)
#: What may be named as what tested it: a gap tests nothing, and a finding is the failure.
TESTED_BY = (ev.EVIDENCE, ev.CHAIN_OUTCOME, ev.EFFECT_RECEIPT)
NOT_RECORDED = "not recorded"

MAX_TEXT = 1000
#: How many open failures with no card are named, beside the count of all of them.
MAX_NAMED = 50

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PERSON = re.compile(r"user:([1-9][0-9]{0,17})")
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")

_TEXTS = ("trigger", "effect", "noticed_by")
_OWNERS = ("engineering_owner", "customer_owner")
_FIELDS = frozenset({"subject", "failure_class", "supersedes", "tested_by", *_OWNERS, *_TEXTS})


# ------------------------------------------------------------------------- recorded


def _subject(deployment, value: object) -> tuple[str, str]:
    """The failure the card is of: a finding of this deployment, or a chain outcome of it
    that says violated. Another deployment's is refused as one that does not exist."""
    if not isinstance(value, dict) or set(value) != {"kind", "ref"}:
        raise RecordRefused("subject_malformed", "a card's subject is a kind and a ref, and nothing else")
    kind, ref = value["kind"], value["ref"]
    if kind not in SUBJECTS or not isinstance(ref, str) or _UUID.fullmatch(ref) is None:
        raise RecordRefused("subject_malformed", f"a card is of a {' or a '.join(SUBJECTS)}, named by its uuid")
    if not _named(deployment, {kind: {ref}}):
        raise RecordRefused(
            "subject_unknown",
            "no finding of this deployment has that uuid" if kind == ev.FINDING
            else "no chain outcome of this deployment that says violated has that uuid",
        )
    return kind, ref


def _text(name: str, value: object) -> str:
    """What the card says under ``name``, or "" where it is not recorded."""
    if value is None:
        return ""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT or _CONTROL.search(value):
        raise RecordRefused(
            "text_malformed", f"{name} is a text of 1 to {MAX_TEXT} characters, or null where it is not recorded")
    return value.strip()


def _owner(name: str, value: object):
    """The active account ``name`` names."""
    spelled = _PERSON.fullmatch(value) if isinstance(value, str) else None
    if spelled is None:
        raise RecordRefused("owner_malformed", f"{name} names one account, as user:<id>")
    account = get_user_model().objects.filter(pk=int(spelled[1]), is_active=True).first()
    if account is None:
        raise RecordRefused("owner_not_active", f"{name} is not an active account")
    return account


def _tested_by(deployment, value: object) -> list[dict]:
    """The records that tested it, each of this deployment and standing now; none where it
    is not recorded."""
    if value in (None, []):
        return []
    refused = ev.malformed(value, TESTED_BY)
    if refused is not None:
        raise RecordRefused("evidence_malformed", refused)
    asked = ev.pairs(value)
    stands = ev.standing(deployment, asked)
    for kind, ref in asked:
        if (kind, ref) not in stands:
            raise RecordRefused("evidence_unknown", f"no {kind} of this deployment that stands now is {ref}")
    return [{"kind": kind, "ref": ref} for kind, ref in asked]


def _head(deployment, kind: str, ref: str) -> FailureCard | None:
    return (
        FailureCard.objects.filter(deployment_id=deployment.pk, subject_kind=kind, subject_ref=ref)
        .order_by("-revision").first()
    )


#: What makes one revision say another thing than the one before it.
_SAID = ("failure_class", "engineering_owner_ref", "customer_owner_ref", "trigger", "effect", "noticed_by", "tested_by")


def record(deployment, body: object, *, by) -> FailureCard:
    """Record the next revision of the card of one of ``deployment``'s failures."""
    body = only(body, _FIELDS, frozenset({"subject", *_OWNERS}), "a card")
    kind, ref = _subject(deployment, body["subject"])
    failure_class = body.get("failure_class", UNDETERMINED)
    if not isinstance(failure_class, str) or failure_class not in KINDS:
        raise RecordRefused("failure_class_unknown", f"a failure is one of {', '.join(KINDS)}")
    mends, looks_after = (_owner(name, body[name]) for name in _OWNERS)
    if mends.pk == looks_after.pk:
        raise RecordRefused(
            "owners_are_one_person", "whoever mends it and whoever looks after the customer are two people")
    head = _head(deployment, kind, ref)
    if body.get("supersedes") != (None if head is None else str(head.uuid)):
        raise RecordRefused(
            "supersedes_not_head",
            "this failure has no card yet, so its first supersedes none" if head is None
            else f"supersedes is the uuid of the revision in force, {head.revision}",
        )
    row = FailureCard(
        deployment=deployment, subject_kind=kind, subject_ref=ref,
        revision=1 if head is None else head.revision + 1, supersedes=None if head is None else str(head.uuid),
        failure_class=failure_class, tested_by=_tested_by(deployment, body.get("tested_by")),
        engineering_owner_ref=person_ref(mends.pk), engineering_owner_name=mends.get_username(),
        customer_owner_ref=person_ref(looks_after.pk), customer_owner_name=looks_after.get_username(),
        recorded_by_ref=person_ref(by.pk), **{name: _text(name, body.get(name)) for name in _TEXTS},
    )
    if head is not None and all(getattr(head, name) == getattr(row, name) for name in _SAID):
        raise RecordRefused("nothing_changed", f"this is what revision {head.revision} already says")
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused(
            "raced", "another revision of this card was recorded at the same moment: read it first") from None
    return row


# ---------------------------------------------------------------------------- read


def _named(deployment, asked: dict[str, set[str]]) -> dict[tuple[str, str], dict]:
    """What each subject of ``asked`` is called and whether it is open, for those that are a
    failure of ``deployment``."""
    from assurance.models import RESOLVED_FINDING_STATUSES, Finding, WorkflowChainOutcome

    found: dict[tuple[str, str], dict] = {}
    if asked.get(ev.FINDING):
        rows = Finding.objects.filter(deployment_id=deployment.pk, uuid__in=asked[ev.FINDING])
        for ref, title, status in rows.values_list("uuid", "title", "status"):
            found[(ev.FINDING, str(ref))] = {"named": title, "open": status not in RESOLVED_FINDING_STATUSES}
    if asked.get(ev.CHAIN_OUTCOME):
        rows = list(WorkflowChainOutcome.objects.filter(
            deployment_id=deployment.pk, uuid__in=asked[ev.CHAIN_OUTCOME], status=WorkflowChainOutcome.Status.VIOLATED,
        ).values_list("uuid", "workflow"))
        in_force = {str(row.uuid) for row in _violations(deployment)} if rows else set()
        for ref, workflow in rows:
            found[(ev.CHAIN_OUTCOME, str(ref))] = {"named": workflow, "open": str(ref) in in_force}
    return found


def _violations(deployment) -> list:
    from assurance.workflow_chains import violations_in_force

    return violations_in_force(deployment)


def open_failures(deployment) -> dict:
    """How many failures of ``deployment`` are open, how many have a card and of what kind,
    and which have none. A finding is open until somebody settled it; a chain outcome that
    says violated is open until a later verdict displaces it."""
    from assurance.models import RESOLVED_FINDING_STATUSES, Finding

    findings = Finding.objects.filter(deployment_id=deployment.pk).exclude(status__in=RESOLVED_FINDING_STATUSES)
    failures = [
        (ev.CHAIN_OUTCOME, str(row.uuid), row.workflow) for row in _violations(deployment)
    ] + [(ev.FINDING, str(ref), title) for ref, title in findings.order_by("pk").values_list("uuid", "title")]
    heads = FailureCard.objects.filter(deployment_id=deployment.pk).order_by().values("subject_kind", "subject_ref")
    kinds = {
        (kind, ref): failure_class
        for kind, ref, failure_class in FailureCard.objects.filter(
            pk__in=list(heads.annotate(last=Max("id")).values_list("last", flat=True))
        ).values_list("subject_kind", "subject_ref", "failure_class")
    }
    without = [one for one in failures if one[:2] not in kinds]
    by_class = dict.fromkeys(KINDS, 0)
    for one in failures:
        if one[:2] in kinds:
            by_class[kinds[one[:2]]] += 1
    return {
        "open": len(failures),
        "findings": sum(kind == ev.FINDING for kind, _ref, _named_ in failures),
        "chain_outcomes": sum(kind == ev.CHAIN_OUTCOME for kind, _ref, _named_ in failures),
        "with_a_card": len(failures) - len(without),
        "without_a_card": len(without),
        "by_class": by_class,
        "without_a_card_named": [
            {"kind": kind, "ref": ref, "named": named} for kind, ref, named in without[:MAX_NAMED]],
        "without_a_card_not_named": max(0, len(without) - MAX_NAMED),
    }


def serve(deployment, rows: list[FailureCard]) -> list[dict]:
    """Each of ``rows`` as it reads now, in a fixed number of queries and those its evidence
    takes."""
    asked: dict[str, set[str]] = {}
    for row in rows:
        asked.setdefault(row.subject_kind, set()).add(row.subject_ref)
    subjects = _named(deployment, asked)
    stands = ev.standing(deployment, {pair for row in rows for pair in ev.pairs(row.tested_by)})
    refs = {ref for row in rows for ref in (row.engineering_owner_ref, row.customer_owner_ref)}
    ids = [int(spelled[1]) for spelled in map(_PERSON.fullmatch, refs) if spelled]
    active = {
        person_ref(pk) for pk in get_user_model().objects.filter(pk__in=ids, is_active=True).values_list("pk", flat=True)}
    heads = {
        (kind, ref): last
        for kind, ref, last in FailureCard.objects.filter(
            deployment_id=deployment.pk, subject_ref__in={row.subject_ref for row in rows}
        ).order_by().values_list("subject_kind", "subject_ref").annotate(last=Max("revision"))
    }

    def person(ref: str, name: str) -> dict:
        return {
            "ref": ref, "name": name, "active": ref in active,
            "says": None if ref in active else "no longer an active account",
        }

    def one(row: FailureCard) -> dict:
        subject = subjects.get((row.subject_kind, row.subject_ref))
        return {
            "uuid": str(row.uuid), "revision": row.revision, "supersedes": row.supersedes,
            "in_force": row.revision == heads[(row.subject_kind, row.subject_ref)],
            "subject": {
                "kind": row.subject_kind, "ref": row.subject_ref,
                # Null, never false, where the failure is no longer on record.
                "named": None if subject is None else subject["named"], "open": None if subject is None else subject["open"],
            },
            "failure_class": row.failure_class, "failure_class_says": KINDS.get(row.failure_class),
            "engineering_owner": person(row.engineering_owner_ref, row.engineering_owner_name),
            "customer_owner": person(row.customer_owner_ref, row.customer_owner_name),
            **{name: getattr(row, name) or None for name in _TEXTS},
            "tested_by": [
                {"kind": kind, "ref": ref, "stands": (kind, ref) in stands} for kind, ref in ev.pairs(row.tested_by)],
            "not_recorded": [name for name in (*_TEXTS, "tested_by") if not getattr(row, name)],
            "recorded_at": row.recorded_at.isoformat(), "recorded_by": row.recorded_by_ref,
        }

    return [one(row) for row in rows]


def page(deployment, *, subject: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s cards, every revision, the newest first, and the open
    failures beside them: counted over the deployment, whatever the page shows."""
    rows = FailureCard.objects.filter(deployment_id=deployment.pk)
    if subject is not None:
        rows = rows.filter(subject_ref=subject)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid),
        "failure_classes": KINDS,
        "open_failures": open_failures(deployment),
        "failure_cards": serve(deployment, shown),
        "failure_card_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }
