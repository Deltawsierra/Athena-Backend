"""A round of guided answers: begun, answered, read back as a draft, and confirmed
(``docs/economics/spec-v1.md``, section 54.2). The questions and the strict reading of an answer
are in :mod:`.engine.guided`; this module keeps the rows and hands the result to what exists.

Confirming a draft records a customer parameter set, version by version as any other, and builds
the scenario with the scenario builder, under that builder's own rules: it names a part of the
system and a finding that makes the event possible, and is refused without them. The run is then
the one everybody uses. Nothing here computes an amount, and :func:`served` holds no figure but
the person's own answers: the draft appears only when enough is answered, and until then the
page says what is missing.

The three writes of a confirmation are three short transactions and not one long one, so that no
lock is held while a scenario is checked. One that broke off is finished by confirming again: the
set and the scenario made of the same answers are found and used, never made twice.
"""

from __future__ import annotations

from assurance.models import Asset, Finding

from . import builder
from .engine import guided as g
from .engine import pack_registry
from .engine import parameter_set as pset
from .engine.money import check_money_currency
from .engine.stated import text
from .first_models import GuidedAnswer, GuidedConfirmation, GuidedRound
from .models import (
    SIMULATION_COMPLETED,
    CustomerParameterSet,
    SimulationResult,
    canonical_digest,
)
from .typed_text import without_credentials

CHOICES_MAX = 50
_OVER = (
    Finding.Status.CLOSED,
    Finding.Status.FALSE_POSITIVE,
    Finding.Status.INVALIDATED,
)
NO_FREQUENCY = "Nobody knows how often it happens, so the result will be the cost of one time and not of a year."
AT_LEAST = (
    "These costs lack a figure nobody knows. The run leaves them out, so its result reads as at least, and it is graded "
    "Unknown: not for decisions about money until somebody has found out."
)
LIMITS = (
    "The run draws no value outside your ranges: a surprise beyond them is not in the result.",
    "How often is drawn at your likeliest value. The width you gave it stays on record and is not drawn from.",
    "The questions come in an order that follows the form of the scenario, not a measurement of your case.",
)


def scenarios() -> list[dict]:
    """Every ready scenario that can be asked about."""
    out = []
    for pack in pack_registry.PACKS.values():
        for one in pack.templates:
            out.append(
                {
                    "pack": pack.pack_id,
                    "template": one.template_id,
                    "name": one.name,
                    "of": pack.name,
                    "questions": len(g.questions(pack, one)),
                }
            )
    return out


def begin(deployment, body: dict, *, author, place=None) -> GuidedRound:
    """A new round, not saved: which scenario, in which currency, from which taken place."""
    pack, chosen = g.scenario(body["pack"], body["template"])
    check_money_currency(body["currency"])
    said = {
        "pack": pack.pack_id,
        "template": chosen.template_id,
        "version": chosen.version,
        "currency": body["currency"],
        "title": without_credentials(text(body["title"], "title"))[:200],
        "place": place,
    }
    return GuidedRound(deployment=deployment, author=author, said=said)


class Round:
    """One round with its verified answers, read once."""

    def __init__(self, row: GuidedRound):
        if not row.holds():
            raise g.GuidedRefused("guided_not_verified", "round")
        self.row, self.currency = row, row.said["currency"]
        self.pack = pack_registry.pack_of(row.said["pack"])
        self.template = self.pack.catalogue[(row.said["template"], row.said["version"])]
        self.questions = g.questions(self.pack, self.template)
        self.answers: dict[str, GuidedAnswer] = {}
        for answer in GuidedAnswer.objects.filter(round=row).order_by("id"):
            if not answer.holds():
                raise g.GuidedRefused("guided_not_verified", "answer")
            self.answers[answer.said["question"]] = answer
        self.confirmed = (
            GuidedConfirmation.objects.filter(round=row)
            .select_related("scenario")
            .first()
        )
        if self.confirmed is not None and not self.confirmed.holds():
            raise g.GuidedRefused("guided_not_verified", "confirmation")

    @property
    def said(self) -> dict:
        return {name: answer.said for name, answer in self.answers.items()}

    def answer(self, body: dict, *, author) -> GuidedAnswer:
        """One answer, not saved."""
        if self.confirmed is not None:
            raise g.GuidedRefused("guided_confirmed_already")
        asked = g.question_of(self.questions, body.pop("question", None))
        said = g.read_answer(asked, body)
        return GuidedAnswer(
            deployment=self.row.deployment,
            round=self.row,
            author=author,
            said=without_credentials(said),
        )

    def draft(self) -> dict | None:
        """The draft as it would be confirmed, with its digest, or none while something is missing."""
        said = self.said
        if g.missing(self.questions, self.template, said):
            return None
        self.day = max(a.recorded_at for a in self.answers.values()).date().isoformat()
        refs = {name: str(answer.uuid) for name, answer in self.answers.items()}
        made = g.draft(self.pack, self.questions, said, self.currency, refs, self.day)
        return {**made, "as_of": self.day, "digest": canonical_digest(made)}

    def set_key(self) -> str:
        return f"guided-{self.row.uuid.hex[:16]}"

    def confirm(self, digest, part, finding, *, author) -> GuidedConfirmation:
        """The set recorded, the scenario built, and the confirmation of both, saved."""
        if self.confirmed is not None:
            raise g.GuidedRefused("guided_confirmed_already")
        made = self.draft()
        if made is None:
            raise g.GuidedRefused("guided_not_enough")
        if digest != made["digest"]:
            raise g.GuidedRefused("guided_read_differs")
        deployment, document = self.row.deployment, made["parameter_set"]
        version = CustomerParameterSet.current(deployment, self.set_key())
        if (
            version is None
            or version.content_digest != pset.parse_document(document).digest()
        ):
            version = CustomerParameterSet.record(
                deployment, self.set_key(), document, author=author
            )
        effect_type, process = g.effect_of(self.pack, self.template)
        body = {
            "title": self.row.said["title"],
            "parameter_set": {"set_key": self.set_key(), "version": version.version},
            "currency": self.currency,
            "as_of": made["as_of"],
            "effects": [
                {
                    "key": "event",
                    "origin": "hypothetical",
                    "effect_type": effect_type,
                    "asset": part,
                    "business_process": process,
                    "attributes": made["attributes"],
                }
            ],
            "findings": [
                {"finding": finding, "effect": "event", "role": "prerequisite"}
            ],
        }
        if not self.pack.banking:
            body["pack"] = self.pack.pack_id
        scenario, _ = builder.build(deployment, body, author=author)
        row = GuidedConfirmation(
            deployment=deployment,
            round=self.row,
            scenario=scenario,
            author=author,
            said={
                "draft": digest,
                "set_key": self.set_key(),
                "version": version.version,
                "part": part,
                "finding": finding,
            },
        )
        row.save()
        return row


def _choices(deployment) -> dict:
    """The parts and the findings a confirmation may name."""
    parts = Asset.objects.filter(deployment=deployment).order_by("id")
    findings = (
        Finding.objects.filter(deployment=deployment)
        .exclude(status__in=_OVER)
        .order_by("id")
    )
    return {
        "parts": [
            {"uuid": str(a.uuid), "name": without_credentials(a.name)}
            for a in parts[:CHOICES_MAX]
        ],
        "findings": [
            {"uuid": str(f.uuid), "title": without_credentials(f.title)}
            for f in findings[:CHOICES_MAX]
        ],
        "more_parts": max(parts.count() - CHOICES_MAX, 0),
        "more_findings": max(findings.count() - CHOICES_MAX, 0),
    }


def _figures(one: Round) -> list[dict]:
    """The person's answers, each with where it comes from in words."""
    out = []
    for q in one.questions:
        answer = one.answers.get(q.name)
        if answer is None:
            continue
        how = answer.said["how"]
        out.append(
            {
                **answer.said,
                "says": "Nobody knows it yet. It stays open and is not a nought."
                if how == g.OPEN
                else g.MARKS[how],
                "uuid": str(answer.uuid),
                "by": answer.author_username,
                "recorded_at": answer.recorded_at.isoformat(),
            }
        )
    return out


def served(one: Round) -> dict:
    """A round as the page shows it."""
    row = one.row
    missing = g.missing(one.questions, one.template, one.said)
    draft = one.draft()
    asked = [q.as_dict(one.currency) for q in one.questions]
    waits = [q for q in asked if q["question"] not in one.answers]
    choices = _choices(row.deployment)
    left_out = g.open_costs(one.template, one.said)
    if draft is not None and one.confirmed is None:
        for named, what in (
            ("parts", "a part of the system"),
            ("findings", "a finding that makes it possible"),
        ):
            if not choices[named]:
                missing.append(
                    {
                        "question": None,
                        "why": f"no {named[:-1]} is recorded for this system, and a scenario "
                        f"names {what}",
                    }
                )
    confirmed = None
    if one.confirmed is not None:
        run = (
            SimulationResult.objects.filter(
                scenario=one.confirmed.scenario, status=SIMULATION_COMPLETED
            )
            .order_by("-id")
            .first()
        )
        confirmed = {
            **one.confirmed.said,
            "by": one.confirmed.author_username,
            "recorded_at": one.confirmed.recorded_at.isoformat(),
            "scenario": str(one.confirmed.scenario.uuid),
            "run": None if run is None else str(run.uuid),
            "next": "Run the scenario." if run is None else "Read the result.",
        }
    return {
        "round": str(row.uuid),
        **row.said,
        "name": one.template.name,
        "by": row.author_username,
        "recorded_at": row.recorded_at.isoformat(),
        "answered": len(one.answers),
        "of": len(asked),
        "next": waits[0] if waits and one.confirmed is None else None,
        "questions": asked,
        "answers": _figures(one),
        "range_steps": [{"step": step, "says": says} for step, says in g.RANGE_STEPS],
        "missing": missing,
        "draft": draft,
        "without_frequency": NO_FREQUENCY
        if one.said.get(g.FREQUENCY, {}).get("how") == g.OPEN
        else None,
        "left_out": {"costs": left_out, "says": AT_LEAST if left_out else None},
        "limits": list(LIMITS),
        "choose": choices if one.confirmed is None else None,
        "confirmed": confirmed,
        "second_opinion": dict(g.SECOND_OPINION),
    }


__all__ = ["Round", "begin", "scenarios", "served"]
