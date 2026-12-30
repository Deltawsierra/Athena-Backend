"""Acceptance criteria agreed to, and read against the runs on record.

Criteria are written by one administrator and agreed to by another (:func:`agree`), and are
in force from then: until somebody else has agreed to them they judge no run. The agreement
is the one answer a person gives to a list of criteria. It names the criteria by their
digest, so nobody agrees to words they were not shown, and it says who agreed here and when.
It never says that the customer did: that is not recorded, and every reading says so.

What each criterion reads is computed from the measured runs that name the version
(:mod:`assurance.records.acceptance`), and no release decision reads any of it.
"""

from __future__ import annotations

from datetime import datetime

from django.db import transaction

from assurance import tested_under
from assurance.incident_scope import person_ref

from . import acceptance as ac
from . import fixed_lists as fl
from . import runs
from .agreement_words import NOT_COUNTED
from .lists import as_fixed, head_versions
from .models import FixedList, ListAnswer, MeasuredRun
from .refusals import RecordRefused, only

NOT_RECORDED = "the customer's own agreement is not recorded"


def _names(row: FixedList) -> list[dict]:
    """What an agreement to ``row`` names as its evidence: the criteria themselves."""
    return [{"kind": ac.CRITERIA, "ref": row.content_digest}]


def agree(deployment, fixed_list: FixedList, body: object, *, by) -> ListAnswer:
    """Record that ``by`` agrees to the version of the criteria in force of writing."""
    body = only(body, frozenset({"item", "answer", "evidence"}), frozenset({"item", "answer"}), "an answer")
    if body["item"] != ac.AGREED:
        raise RecordRefused(
            "answers_are_computed", f"nobody types an answer to a criterion: the one item to answer is {ac.AGREED}")
    if body["answer"] != fl.YES:
        raise RecordRefused("answer_unknown", f"{ac.AGREED} is answered {fl.YES}, or left alone: a change is a new version")
    why = ac.unreadable(as_fixed(fixed_list, deployment))
    if why is not None:
        raise RecordRefused("list_unreadable", f"these criteria cannot be read, so nobody can agree to them: {why}")
    if head_versions(deployment, [fixed_list])[fixed_list.pk] != fixed_list.version:
        raise RecordRefused("list_superseded", "a later version of these criteria was written: agree to that one")
    if body.get("evidence") != _names(fixed_list):
        raise RecordRefused(
            "evidence_malformed", f"an agreement names the criteria it is to: one {ac.CRITERIA}, by their content_digest")
    if person_ref(by.pk) == fixed_list.fixed_by_ref:
        raise RecordRefused("agreed_by_the_writer", "whoever wrote the criteria cannot agree to them: another administrator does")
    if agreements([fixed_list]):
        raise RecordRefused("already_agreed", "somebody has agreed to these criteria already")
    row = ListAnswer(
        list=fixed_list, item_id=ac.AGREED, answer=fl.YES, evidence=_names(fixed_list), answered_by_ref=person_ref(by.pk))
    with transaction.atomic():
        row.save()
    return row


def agreements(rows: list[FixedList]) -> dict[int, tuple[str, datetime]]:
    """Who first agreed to each of ``rows``, and when, by its key: one nobody agreed to is
    absent, and so is one only its own writer did."""
    lists = {row.pk: row for row in rows}
    found: dict[int, tuple[str, datetime]] = {}
    for one in ListAnswer.objects.filter(list_id__in=list(lists), item_id=ac.AGREED, answer=fl.YES).order_by("id"):
        row = lists[one.list_id]
        if one.answered_by_ref != row.fixed_by_ref and one.evidence == _names(row):
            found.setdefault(row.pk, (one.answered_by_ref, max(one.answered_at, row.fixed_at)))
    return found


def _agreement(row: FixedList, agreed: tuple[str, datetime] | None) -> dict:
    if agreed is None:
        return {
            "agreed_by": None, "in_force_from": None,
            "reads": f"written by {row.fixed_by_ref}, and nobody else has agreed to them; {NOT_RECORDED}",
        }
    return {
        "agreed_by": agreed[0], "in_force_from": agreed[1].isoformat(), "reads": f"agreed here by {agreed[0]}; {NOT_RECORDED}",
    }


def outlines(deployment, rows: list[FixedList]) -> dict[int, dict]:
    """What each of ``rows`` asks and who agreed to it, with no run read: a page of lists
    says where each is read."""
    agreed = agreements(rows)
    out = {}
    for row in rows:
        why = ac.unreadable(as_fixed(row, deployment))
        out[row.pk] = {
            "readable": why is None, "release": None, "agreement": _agreement(row, agreed.get(row.pk)),
            "items": None if why is not None else [
                {"id": item["id"], "text": item["text"], "asks": ac.asks(item)} for item in row.items],
            "reads": f"these criteria cannot be read: {why}" if why is not None else (
                "what the runs say of these is read one version at a time, beside its answers"),
        }
    return out


def _until(deployment, row: FixedList) -> datetime | None:
    """Since when a later version of the same criteria has been in force."""
    later = list(FixedList.objects.filter(
        deployment_id=deployment.pk, purpose=row.purpose, key=row.key, version__gt=row.version))
    return min((since for _by, since in agreements(later).values()), default=None)


def _tested_under(deployment) -> dict:
    """The agreement in force now, in its fixed words. That a customer agreed to these criteria is
    another matter, and is said nowhere."""
    read = tested_under.of(deployment)
    return {name: read[name] for name in ("known", "contract", "differs", "warning", "lines")}


def reading(deployment, row: FixedList) -> dict:
    """What the runs on record say of each criterion of ``row``."""
    agreed = agreements([row]).get(row.pk)
    # The oldest first, and one more than is read, so that a run left out is never silent.
    named = list(
        MeasuredRun.objects.filter(deployment_id=deployment.pk, criteria_digest=row.content_digest)
        .order_by("id")[: ac.MAX_RUNS + 1]
    )
    judged = [
        ac.Run(
            ref=one["uuid"], name=one["run"], family=one["family"], basis=one["basis"], ended=one["ended"],
            document=one["document"], opened=one["window_start"], recorded=one["recorded_at"],
            corrected_by=one["corrected_by"], gate_mode=one["agreement"]["gate_mode"],
            not_under_agreement=one["agreement"]["says"] if one["agreement"]["code"] == NOT_COUNTED else None,
        )
        for one in runs.serve(deployment, named)
    ]
    return {
        "agreement": _agreement(row, agreed), "tested_under": _tested_under(deployment),
        **ac.read(
            as_fixed(row, deployment), judged, in_force=None if agreed is None else agreed[1], until=_until(deployment, row)),
    }
