"""Guided answers: short questions in place of empty fields, for any ready scenario
(``docs/economics/spec-v1.md``, section 54.2).

:func:`questions` lists what one template reads, in the order it is asked: how often first,
because it multiplies everything, then what drives most of the costs, then what is added once.
That order follows the form of the scenario. It is not a measurement of what matters most for
one customer, which nobody can say before there are figures. :func:`read_answer` reads one
answer strictly, :func:`draft` turns the answers into a parameter-set document and an effect's
attributes, each figure with the answer it came from, and :func:`missing` says what is still
needed before there may be a figure at all.

An answer is one of three. **From records**: one exact figure and where it stands. **A range**:
the low end, the high end, the likeliest, and whether the person would be surprised to see it
outside; one who would not be is asked for a wider range and nothing is kept. **Not known**:
the figure stays open, or takes a starting value (:data:`.guided_words.STARTS`) that says in
its own evidence that it is an assumption nobody estimated.

What it refuses is in :data:`REFUSALS`. It fills nothing in by itself, proposes no figure, and
calls no AI: :data:`SECOND_OPINION` is a seat with nobody in it.

Pure: no Django, no database, no clock.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from types import MappingProxyType

from . import pack_registry
from . import parameter_set as pset
from . import templates as tpl
from .formulas import MARKET_VALUE, Direction, formula
from .guided_words import STARTS, WORDS
from .money import MoneyRefused, decimal_text, parse_decimal
from .pack_base import Pack
from .parameters import MONEY_UNITS, Unit
from .provenance import SourceType
from .stated import StatedRefused, text

REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "guided_malformed": "an answer is a figure from records with where it stands, a range, or that it is not known",
        "guided_scenario_unknown": "no ready scenario has this name in this pack",
        "guided_question_unknown": "this scenario asks no such question",
        "guided_figure_malformed": "a figure is nought or more, written as a plain decimal text such as 12.5",
        "guided_share_above_hundred": "a share is asked as so many of a hundred: 0 to 100",
        "guided_range_inverted": "the low end is below the high end, and the likeliest is between them",
        "guided_range_too_narrow": (
            "you would not be surprised to see it outside, so the range is too narrow: make the low end lower or the "
            "high end higher until you would be, then answer again"
        ),
        "guided_only_from_records": "this figure counts only from your own records: without one, answer that you do not know",
        "guided_no_starting_value": "there is no honest starting value for this figure: it stays open until somebody knows",
        "guided_never_happens": "how often is above nought: for something rare, once in twenty years is 0.05",
        "guided_not_enough": "answers are still missing, so there is no figure yet",
        "guided_read_differs": "the digest sent is not this draft's: what would be confirmed is not what was read",
        "guided_confirmed_already": "this round is confirmed: a change is a new round",
        "guided_not_verified": "a stored row no longer gives its own digest or its key's mark",
    }
)


class GuidedRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


#: The seat of an AI as a second opinion: a door that is off. Nothing reads it but the page.
SECOND_OPINION: Mapping[str, object] = MappingProxyType(
    {
        "on": False,
        "model": None,
        "asked": 0,
        "says": "No AI is asked. If one ever is, its answer is shown beside yours, marked as a guess and never as evidence.",
    }
)

RECORDS, ESTIMATE, ASSUMPTION, OPEN = "from_records", "estimate", "assumption", "open"
LEAVE_OPEN, STARTING_VALUE = "leave_open", "starting_value"
FREQUENCY, VARIABLE, PACK_INPUT, ATTRIBUTE = (
    "frequency",
    "variable",
    "pack_input",
    "attribute",
)
_WHERE = {
    tpl.SourceKind.PARAMETER_SET: VARIABLE,
    tpl.SourceKind.PACK_INPUT: PACK_INPUT,
    tpl.SourceKind.EFFECT_ATTRIBUTE: ATTRIBUTE,
}
_HUNDRED = Decimal(100)

#: How a range is asked for, one step after the other, and what each step guards against.
RANGE_STEPS = (
    (
        "low",
        "First the low end: a value so low that you would be surprised if the truth were lower.",
    ),
    (
        "high",
        "Then the high end: a value so high that you would be surprised if the truth were higher.",
    ),
    (
        "likeliest",
        "Only now the likeliest. Asked first, it would pull both ends towards itself.",
    ),
    (
        "surprised_outside",
        "Would you be surprised to see the truth outside your range? If not, make it wider.",
    ),
)


@dataclass(frozen=True)
class Question:
    """One figure a scenario reads, as it is asked."""

    name: str
    where: str
    unit: Unit
    goes_into: tuple[str, ...]
    raises: bool
    needed: bool = False
    only_records: bool = False

    def as_dict(self, currency: str) -> dict:
        asked, example, who = WORDS[self.name]
        start = STARTS.get(self.name)
        if self.where == FREQUENCY:
            why = "Every cost is multiplied by it. Without it there is a cost for each time, and none for a year."
        else:
            why = (
                f"It goes into: {', '.join(k.replace('-', ' ') for k in self.goes_into)}. "
                f"A higher answer makes the loss {'larger' if self.raises else 'smaller'}."
            )
        return {
            "question": self.name,
            "asks": asked,
            "unit": _unit(self, currency),
            "example": f"{example}. Made up, to show the form.",
            "why": why,
            "who_could_know": who,
            "must_be_known": self.needed,
            "only_from_records": self.only_records,
            "starting_value": None
            if start is None
            else {
                "low": start[0],
                "likeliest": start[1],
                "high": start[2],
                "rests_on": start[3],
                "is": "an assumption that nobody estimated",
            },
        }


def _unit(question: Question, currency: str) -> str:
    if question.where == FREQUENCY:
        return "times a year"
    if question.unit in MONEY_UNITS:
        return currency
    return {
        Unit.RATIO: "of a hundred",
        Unit.HOURS: "hours",
        Unit.YEARS: "years",
        Unit.DAYS: "days",
        Unit.COUNT_PER_DAY: "a day",
    }.get(question.unit, "a number")


def scenario(pack_id, template_id) -> tuple[Pack, tpl.Template]:
    """The named ready scenario, in its newest version, or refused."""
    pack = pack_registry.PACKS.get(pack_id) if isinstance(pack_id, str) else None
    found = [t for t in pack.templates if t.template_id == template_id] if pack else []
    if not found:
        raise GuidedRefused(
            "guided_scenario_unknown", f"{pack_id!r}, {template_id!r}"[:200]
        )
    return pack, max(found, key=lambda t: t.version)


def effect_of(pack: Pack, chosen: tpl.Template) -> tuple[str, str]:
    """An effect type and a business process that this template, and no other, takes."""
    for scope in chosen.scope:
        for process in pack.business_process_codes:
            taken = pack.in_scope(scope.effect_type.value, process.value)
            if taken and taken[0].key == chosen.key:
                return scope.effect_type.value, process.value
    raise GuidedRefused("guided_scenario_unknown", chosen.template_id)


def questions(pack: Pack, chosen: tpl.Template) -> tuple[Question, ...]:
    """What ``chosen`` reads, each figure once, in the order it is asked."""
    held: dict[tuple[str, str], dict] = {}
    for at, spec in enumerate(chosen.components):
        inputs = {
            i.name: i for i in formula(spec.formula_id, spec.formula_version).inputs
        }
        for place, (read_as, source) in enumerate(spec.sources.items()):
            one = held.setdefault(
                (_WHERE[source.kind], source.name),
                {
                    "into": [],
                    "last": True,
                    "added": True,
                    "at": (at, place),
                    "raises": False,
                    "needed": False,
                    "only": False,
                },
            )
            entry = inputs[read_as]
            one["into"].append(spec.component_key)
            one["last"] = one["last"] and (
                spec.family == MARKET_VALUE or chosen.is_optional(spec)
            )
            one["added"] = one["added"] and len(spec.sources) == 1
            one["raises"] = one["raises"] or entry.direction is Direction.INCREASES
            one["needed"] = one["needed"] or (
                source.kind is tpl.SourceKind.PACK_INPUT
                and not chosen.is_optional(spec)
            )
            one["only"] = one["only"] or (
                entry.accepted_sources is not None
                and SourceType.EXPERT_ESTIMATE not in entry.accepted_sources
            )
    order = sorted(
        held.items(),
        key=lambda kv: (
            kv[1]["last"],
            kv[1]["added"],
            -len(kv[1]["into"]),
            kv[1]["at"],
        ),
    )
    units = {
        VARIABLE: pset.VARIABLES,
        PACK_INPUT: pack.inputs,
        ATTRIBUTE: pack.attributes,
    }
    return (
        Question(
            FREQUENCY,
            FREQUENCY,
            Unit.COUNT,
            tuple(c.component_key for c in chosen.components),
            True,
        ),
        *(
            Question(
                name,
                where,
                units[where][name].unit,
                tuple(one["into"]),
                one["raises"],
                one["needed"],
                one["only"],
            )
            for (where, name), one in order
        ),
    )


def question_of(asked: tuple[Question, ...], name) -> Question:
    for question in asked:
        if question.name == name:
            return question
    raise GuidedRefused("guided_question_unknown", repr(name)[:80])


def _figure(value, question: Question, path: str) -> Decimal:
    try:
        figure = parse_decimal(value, path)
    except MoneyRefused as refused:
        raise GuidedRefused(
            "guided_figure_malformed", f"{path}: {refused.code}"
        ) from None
    if figure < 0:
        raise GuidedRefused("guided_figure_malformed", path)
    if question.unit is Unit.RATIO and figure > _HUNDRED:
        raise GuidedRefused("guided_share_above_hundred", path)
    return figure


def read_answer(question: Question, body) -> dict:
    """The stored document of one answer, in the unit it was asked in, or a refusal."""
    if not isinstance(body, Mapping):
        raise GuidedRefused("guided_malformed")
    said = {"question": question.name}
    if set(body) == {"exact", "stands_in"}:
        figure = _figure(body["exact"], question, "exact")
        try:
            where = text(body["stands_in"], "stands_in")
        except StatedRefused as refused:
            raise GuidedRefused("guided_malformed", str(refused)) from None
        if len(where) > 300:
            raise GuidedRefused(
                "guided_malformed", "stands_in is at most 300 characters"
            )
        low = likeliest = high = figure
        said |= {"how": RECORDS, "stands_in": where}
    elif set(body) == {"low", "high", "likeliest", "surprised_outside"}:
        if question.only_records:
            raise GuidedRefused("guided_only_from_records", question.name)
        low, high, likeliest = (
            _figure(body[k], question, k) for k in ("low", "high", "likeliest")
        )
        if not low <= likeliest <= high or low == high:
            raise GuidedRefused("guided_range_inverted")
        if body["surprised_outside"] is not True:
            raise GuidedRefused(
                "guided_range_too_narrow"
                if body["surprised_outside"] is False
                else "guided_malformed"
            )
        said |= {"how": ESTIMATE, "surprised_outside": True}
    elif body == {"not_known": LEAVE_OPEN}:
        return said | {"how": OPEN}
    elif body == {"not_known": STARTING_VALUE}:
        start = STARTS.get(question.name)
        if start is None:
            raise GuidedRefused("guided_no_starting_value", question.name)
        low, likeliest, high = map(Decimal, start[:3])
        said |= {"how": ASSUMPTION, "rests_on": start[3]}
    else:
        raise GuidedRefused("guided_malformed")
    if question.where == FREQUENCY and likeliest == 0:
        raise GuidedRefused("guided_never_happens")
    return said | {
        "low": decimal_text(low),
        "likeliest": decimal_text(likeliest),
        "high": decimal_text(high),
    }


#: What the evidence of a figure begins with, by how it was answered.
MARKS = MappingProxyType(
    {
        RECORDS: "From the customer's records",
        ESTIMATE: "A person's estimate, given as a range",
        ASSUMPTION: "ASSUMPTION, estimated by nobody",
    }
)


def _entry(
    question: Question, said: Mapping, currency: str, ref: str, day: str
) -> dict:
    """One answer as an entry of a parameter-set document."""
    scale = _HUNDRED if question.unit is Unit.RATIO else 1
    points = {
        k: decimal_text(Decimal(said[v]) / scale)
        for k, v in (("low", "low"), ("base", "likeliest"), ("high", "high"))
    }
    rests = said.get("stands_in") or said.get("rests_on")
    entry = {
        "unit": question.unit.value,
        **points,
        "source_type": (
            SourceType.CUSTOMER_PROVIDED
            if said["how"] == RECORDS
            else SourceType.EXPERT_ESTIMATE
        ).value,
        "evidence_ref": f"{MARKS[said['how']]}{f': {rests}' if rests else ''} (guided answer {ref})",
        "effective_date": day,
    }
    if question.unit in MONEY_UNITS:
        entry["currency"] = currency
    if question.where == FREQUENCY:
        # A count of events a year, at the likeliest rate. The width of the range stays on record
        # and is not drawn from: the page says so.
        entry["distribution"] = {
            "id": "poisson",
            "version": 1,
            "params": {"rate": points["base"]},
        }
    return entry


def missing(
    asked: tuple[Question, ...], chosen: tpl.Template, answers: Mapping[str, Mapping]
) -> list[dict]:
    """What is still needed before there may be a figure: every question answered, even with "I do
    not know"; what the scenario cannot be built without; one figure of the parameter set, which
    is never empty; and one cost with all of its figures."""
    out = [
        {"question": q.name, "why": "not answered yet"}
        for q in asked
        if q.name not in answers
    ]
    if out:
        return out
    known = {q.name for q in asked if answers[q.name]["how"] != OPEN}
    out = [
        {
            "question": q.name,
            "why": f"the scenario cannot be built without it; ask {WORDS[q.name][2]}",
        }
        for q in asked
        if q.needed and q.name not in known
    ]
    if not out and not any(q.name in known for q in asked if q.where != ATTRIBUTE):
        out = [
            {
                "question": q.name,
                "why": f"your own figures are all open, and at least one is needed; ask {WORDS[q.name][2]}",
            }
            for q in asked
            if q.where != ATTRIBUTE
        ]
    whole = any(
        spec.family != MARKET_VALUE
        and all(s.name in known for s in spec.sources.values())
        for spec in chosen.components
    )
    if not whole and not out:
        out = [
            {
                "question": None,
                "why": "not one cost has all of its figures: every one of them needs somebody who knows",
            }
        ]
    return out


def open_costs(chosen: tpl.Template, answers: Mapping[str, Mapping]) -> list[str]:
    """The cash costs that lack a figure nobody knows: the run leaves them out and says so."""
    unknown = {name for name, said in answers.items() if said["how"] == OPEN}
    return [
        spec.component_key.replace("-", " ")
        for spec in chosen.components
        if spec.family != MARKET_VALUE
        and not chosen.is_optional(spec)
        and unknown & {s.name for s in spec.sources.values()}
    ]


def draft(
    pack: Pack,
    asked: tuple[Question, ...],
    answers: Mapping[str, Mapping],
    currency: str,
    refs: Mapping[str, str],
    day: str,
) -> dict:
    """The parameter-set document and the effect's attributes the answers make."""
    held: dict[str, dict] = {VARIABLE: {}, PACK_INPUT: {}, ATTRIBUTE: {}, FREQUENCY: {}}
    for q in asked:
        if answers[q.name]["how"] != OPEN:
            held[q.where][q.name] = _entry(
                q, answers[q.name], currency, refs[q.name], day
            )
    document = {"variables": held[VARIABLE]}
    if not pack.banking:
        document |= {"pack": pack.pack_id, "pack_inputs": held[PACK_INPUT]}
    if held[FREQUENCY]:
        document["frequency"] = held[FREQUENCY][FREQUENCY]
    return {"parameter_set": document, "attributes": held[ATTRIBUTE]}


__all__ = [
    "RANGE_STEPS",
    "REFUSALS",
    "SECOND_OPINION",
    "GuidedRefused",
    "Question",
    "draft",
    "effect_of",
    "missing",
    "open_costs",
    "question_of",
    "questions",
    "read_answer",
    "scenario",
]
