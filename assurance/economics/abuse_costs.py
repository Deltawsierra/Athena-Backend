"""What abuse costs, in four columns that are never added together
(``docs/economics/spec-v1.md``, section 39).

Someone who runs a service open to bots and agents asks one question and is usually given
one number. There are four answers, and they are not of one kind:

- **Money really spent** (:data:`MONEY_SPENT`): what the customer's own records show was
  billed, paid out or spent on answering abuse in the period. One amount, never a range, and
  never an estimate.
- **Load avoided** (:data:`LOAD_AVOIDED`): requests not served, messages not sent, units a
  model did not produce, hours a machine did not run. Counted in those units and never in
  money. **No price is put on a blocked request**: what it would have cost is not known, and
  a price times a count would read as money saved.
- **Loss from the model** (:data:`MODELED_LOSS`): what a scenario's run computed, read from
  that run and never from the request. Only a version that is approved now, with a completed
  run whose stored rows verify, is read: the rule of the exposure report (section 38), who
  may approve included. It is an exposure, never money lost.
- **What the defence costs** (:data:`DEFENCE_COST`): what was paid for it, what it is planned
  to cost, and the people it held up by mistake, who are counted and not priced.

The rules it keeps:

- **Its inputs are the parameter set's** (section 19): each figure is an entry of that
  document, read by its own parser with its own refusals: a low, a base and a high value as
  decimal strings, the unit, the currency, the source type, the evidence and its dates.
- **Its rounding is the engine's**: an amount is shown at its currency's minor unit
  (:meth:`~.engine.money.Money.display_amount`), beside the amount as stated.
- **Its evidence words are the report's** (:mod:`.exposure_measures`): every amount of money is
  a ``mythos_core.measures`` measure or says why it is not one, with its kind, its period and
  its standing. A stated amount rests on ``reported``: the customer states it and nobody here
  saw the booking, so it never reads ``measured``.
- **Nothing is added**, not within a column and not across two: :func:`_beside` gives, for
  each two columns, the reason they do not add, and where both hold money it is the core's.
- **Not known is said.** A line nobody gave a figure for reads :data:`NOT_KNOWN`, with the
  reason. It is never zero and never left out. A zero somebody stated, with its evidence, is a
  figure.

It records nothing, signs nothing and asks no engine: the same request over the same stored
run gives the same document, with its own digest. Nothing here is on a stop path: it is
reached only from its route (:mod:`.abuse_costs_api`), which imports it inside the view.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation
from itertools import combinations
from types import MappingProxyType

from mythos_core import measures
from mythos_core import status as core_status

from . import exposure_measures as em
from . import exposure_report, report
from .engine import parameter_set as pset
from .engine.money import MoneyRefused, decimal_text
from .engine.parameters import MONEY_UNITS, POINTS, Parameter, ParameterRefused, Unit
from .engine.provenance import SourceType

#: The document's format, named as every format economics serves is.
JSON_SCHEMA = "mythos.economics.abuse-costs/v1"
#: Every key of the document, in order.
JSON_FIELDS = ("schema", "deployment", "period", "status", "rules", "columns", "beside", "kinds", "standings",
               "not_known", "digest")

MONEY_SPENT = "money_spent"
LOAD_AVOIDED = "load_avoided"
MODELED_LOSS = "modeled_loss"
DEFENCE_COST = "defence_cost"
#: The columns, in the order the document shows them.
COLUMNS = (MONEY_SPENT, LOAD_AVOIDED, MODELED_LOSS, DEFENCE_COST)

TITLES: Mapping[str, str] = MappingProxyType(
    {
        MONEY_SPENT: "Money really spent",
        LOAD_AVOIDED: "Load avoided",
        MODELED_LOSS: "Loss from the model",
        DEFENCE_COST: "What the defence costs",
    }
)
MEANS: Mapping[str, str] = MappingProxyType(
    {
        MONEY_SPENT: "what abuse cost in the period as the customer's own records show it: billed, paid out or spent",
        LOAD_AVOIDED: "work the service did not do in the period, in units of that work and never in money",
        MODELED_LOSS: "what an approved scenario's own run computed: an exposure, never money lost",
        DEFENCE_COST: "what keeping abuse out cost in the period: what was paid, what is planned, and the people it "
                      "held up by mistake",
    }
)

#: What a line reads that nobody gave a figure for. Never zero.
NOT_KNOWN = "not known"
NOBODY_SAID = "nobody gave a figure"
NO_SCENARIO = "no scenario version was named, so no run was read"

RULES: Mapping[str, str] = MappingProxyType(
    {
        "never_added": "the four columns are of different kinds and are never added, netted or set against each other "
                       "as a return; nor are two lines of one column: this document holds no total",
        "no_price": "no price is put on a blocked request: load avoided is a count or hours, and what it would have "
                    "cost is not known",
        "not_known": "a line nobody gave a figure for reads not known: never zero, and never left out",
        "stated": "a stated figure is the customer's: it rests on the evidence it names, which is not looked up here, "
                  "so no stated figure reads measured",
        "model": "the loss from the model is read from the run of the scenario version the request names, and only "
                 "where that version is approved now and its run's stored rows verify",
        "rounding": "an amount is shown at its currency's minor unit, a tie going to the even digit, beside the "
                    "amount as stated",
        "period": "every stated figure is for the document's period, first and last day included; a modelled figure "
                  "is for its run's valuation day alone",
    }
)

#: What each refusal code of this document means; every other code is the engine's.
REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "not_money_spent": (
            "money really spent is one amount from the customer's own records: a range, an estimate or a benchmark is "
            "not money spent, and is refused there, never shown as spent"
        ),
        "load_is_not_money": (
            "load avoided is a number of things or of hours: an amount of money is refused there, and so is a price "
            "for one blocked request"
        ),
        "modeled_loss_is_not_stated": (
            "nobody states the loss from the model in a request: it is read from the run of an approved scenario "
            "version, which the request may name"
        ),
    }
)


class AbuseCostRefused(ParameterRefused):
    """A figure this document refuses, with one of :data:`REFUSALS`. A
    :class:`~.engine.parameters.ParameterRefused`, so one ``except`` still catches every
    refusal of the engine."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        ValueError.__init__(self, f"{code}: {REFUSALS[code]}" + (f" ({detail})" if detail else ""))


@dataclass(frozen=True)
class Line:
    """One line of a column: its unit, what it means and, for money, the kind it is where it
    was booked (one of the core's)."""

    column: str
    name: str
    unit: Unit
    means: str
    booked: str | None = None


def _lines() -> tuple[Line, ...]:
    U = Unit
    return (
        Line(MONEY_SPENT, "abusive_use_billed", U.MONEY,
             "what providers billed for use by abuse: model calls, messages, hosting", measures.CONFIRMED_LOSS),
        Line(MONEY_SPENT, "paid_out_to_abuse", U.MONEY,
             "refunds, credits and goods that went to abuse and did not come back", measures.CONFIRMED_LOSS),
        Line(MONEY_SPENT, "response_work", U.MONEY,
             "outside help and extra hours booked for answering abuse", measures.REMEDIATION_EXPENSE),
        Line(LOAD_AVOIDED, "requests_not_served", U.COUNT, "requests that were refused and not served"),
        Line(LOAD_AVOIDED, "messages_not_sent", U.COUNT, "text messages and e-mails that were not sent"),
        Line(LOAD_AVOIDED, "model_units_not_used", U.COUNT, "units of model output that were not produced"),
        Line(LOAD_AVOIDED, "machine_hours_not_run", U.HOURS, "hours of machine time that were not run"),
        Line(DEFENCE_COST, "subscriptions", U.MONEY,
             "subscriptions and licences for keeping abuse out", measures.REMEDIATION_EXPENSE),
        Line(DEFENCE_COST, "work_on_the_defence", U.MONEY,
             "hours spent running and tuning the defence", measures.REMEDIATION_EXPENSE),
        Line(DEFENCE_COST, "people_held_up_by_mistake", U.COUNT,
             "customers the defence refused or slowed by mistake: counted, and not priced"),
    )


#: Every line a request may state, by column and name.
LINES: Mapping[str, Mapping[str, Line]] = MappingProxyType(
    {column: MappingProxyType({line.name: line for line in _lines() if line.column == column})
     for column in COLUMNS if column != MODELED_LOSS}
)
#: Sources that are somebody's judgement and not a record.
_ESTIMATES = frozenset({SourceType.EXPERT_ESTIMATE, SourceType.INDUSTRY_BENCHMARK, SourceType.CALCULATED})


@dataclass(frozen=True)
class Wanted:
    """A request, read: its period, the figures it states by column and line, and the
    scenario version it names."""

    start: date
    end: date
    stated: Mapping[str, Mapping[str, Parameter]]
    scenario: str | None


def parse_request(body) -> Wanted:
    """``body`` read exactly, or refused with the engine's code or one of
    :data:`REFUSALS`: ``period`` (its first and last day), and any of the three columns a
    request may state and the ``scenario`` whose run is read."""
    if isinstance(body, dict) and MODELED_LOSS in body:
        raise AbuseCostRefused("modeled_loss_is_not_stated", f"body.{MODELED_LOSS}")
    body = pset._object(body, "body", frozenset({"period"}), frozenset({*LINES, "scenario"}))
    period = pset._object(body["period"], "body.period", frozenset({"start", "end"}), frozenset())
    start, end = (pset._date(period[day], f"body.period.{day}") for day in ("start", "end"))
    if start > end:
        raise MoneyRefused("date_inversion", "body.period.start is after body.period.end")
    scenario = body.get("scenario")
    if scenario is not None and not isinstance(scenario, str):
        raise ParameterRefused("field_malformed", "body.scenario is a scenario version's uuid")
    stated = {}
    for column, lines in LINES.items():
        given = pset._object(body.get(column, {}), f"body.{column}", frozenset(), frozenset(lines))
        stated[column] = {
            name: _entry(lines[name], entry, f"body.{column}.{name}", end) for name, entry in given.items()
        }
    return Wanted(start, end, stated, scenario)


def _entry(line: Line, entry, path: str, end: date) -> Parameter:
    """One stated figure, read by the parameter set's own parser, under this document's
    rules for its column."""
    if line.column == LOAD_AVOIDED and isinstance(entry, dict) and (
        "currency" in entry or str(entry.get("unit")) in {unit.value for unit in MONEY_UNITS}
    ):
        raise AbuseCostRefused("load_is_not_money", path)
    parameter = pset._money_is_not_observed(pset._parameter(line.name, line.unit, entry, path), path)
    if parameter.effective_date > end:
        raise MoneyRefused("date_inversion", f"{path}.effective_date is after the period's last day")
    if line.column == MONEY_SPENT and not _from_a_record(parameter):
        raise AbuseCostRefused("not_money_spent", path)
    return parameter


def _from_a_record(parameter: Parameter) -> bool:
    """Whether a figure is one amount from the customer's own records."""
    return parameter.source_type is SourceType.CUSTOMER_PROVIDED and parameter.low == parameter.base == parameter.high


# ------------------------------------------------------------------ what a stated line says


def _amount(line: Line, label: str, kind: str, money, wanted: Wanted, source: str) -> em.Figure:
    """One stated amount as a measure of ``kind`` for the period, or why the core refuses it.
    Its amount is the text it is shown as, at the minor unit."""
    shown = f"{money.display_amount():f}"
    text = f"{money.currency} {shown}"
    try:
        measure = measures.Measure(
            kind=kind,
            amount=measures.Money(Decimal(shown), money.currency),
            period=measures.Period(wanted.start.isoformat(), wanted.end.isoformat()),
            cumulative=False,
            basis=core_status.REPORTED,
            source=source,
        )
    except (measures.MeasureError, InvalidOperation) as refused:
        why = f"mythos_core.measures refuses it ({getattr(refused, 'code', 'amount_malformed')})"
        return em.Figure(TITLES[line.column], label, text, kind, None, why, unit=money.currency)
    return em.Figure(TITLES[line.column], label, text, kind, measure, None)


def _stated(line: Line, parameter: Parameter, wanted: Wanted, source: str) -> tuple[dict, list[em.Figure]]:
    """A stated line as data, and its amounts as figures (none where it is not money)."""
    values = dict(zip((point.value for point in POINTS), (parameter.low, parameter.base, parameter.high),
                      strict=True))
    one = parameter.low == parameter.base == parameter.high
    entry = {
        "line": line.name,
        "means": line.means,
        "unit": line.unit.value,
        "known": True,
        "why": None,
        "source_type": parameter.source_type.value,
        "evidence_ref": parameter.evidence_ref,
        "effective_date": parameter.effective_date.isoformat(),
        "fresh_until": parameter.fresh_until.isoformat() if parameter.fresh_until else None,
        "stale": parameter.fresh_until is not None and parameter.fresh_until < wanted.end,
    }
    if line.unit not in MONEY_UNITS:
        estimated = not one or parameter.source_type in _ESTIMATES
        return {**entry, "currency": None,
                "as_stated": {point: decimal_text(value) for point, value in values.items()},
                "standing": em.ESTIMATED if estimated else em.UNKNOWN, "figures": []}, []
    # The core has no kind for an estimate of an expense but a planned one: what is not one
    # amount from the customer's records is what the defence is planned to cost.
    kind = line.booked if _from_a_record(parameter) else measures.PLANNED_EXPENSE
    points = {"": parameter.base} if one else values
    figures = [_amount(line, f"{line.name}.{point}" if point else line.name, kind, money, wanted, source)
               for point, money in points.items()]
    return {**entry, "currency": parameter.base.currency,
            "as_stated": {point: decimal_text(value.amount) for point, value in values.items()},
            "standing": em.standing_of(figures[0]), "figures": em.served(figures)}, figures


def _unknown(line: str, means: str, unit: str, why: str) -> dict:
    return {"line": line, "means": means, "unit": unit, "known": False, "why": f"{NOT_KNOWN}: {why}"}


# ------------------------------------------------------------------ the loss from the model


def _modeled(version) -> tuple[list[dict], list[em.Figure], list[str]]:
    """The column read from ``version``'s own run, under the exposure report's rule; or the
    one line that says why nothing was read."""
    unknown = ("scenario_run", MEANS[MODELED_LOSS], Unit.MONEY.value)
    if version is None:
        return [_unknown(*unknown, NO_SCENARIO)], [], [f"{TITLES[MODELED_LOSS]}: {NOT_KNOWN}: {NO_SCENARIO}"]
    built, why = exposure_report.read_version(version)
    if built is None:
        return [_unknown(*unknown, why)], [], [f"{TITLES[MODELED_LOSS]}: {NOT_KNOWN}: {why}"]
    figures, gaps = exposure_report.run_figures(built, TITLES[MODELED_LOSS])
    lines = [{"line": figure["label"], "means": em.MODELED, "unit": Unit.MONEY.value, "known": True, "why": None,
              "standing": figure["standing"], "scenario": str(version.uuid),
              "simulation": built["simulation"]["uuid"], "figures": [figure]}
             for figure in em.served(figures)]
    return lines, figures, [f"{TITLES[MODELED_LOSS]}: {gap}" for gap in gaps]


# ------------------------------------------------------------------ the document


def _beside(figures: Mapping[str, list[em.Figure]], known: Mapping[str, bool]) -> list[dict]:
    """Each two columns and why they are not added: the core's own reason where both hold an
    amount of money, and otherwise that one of them is no money, or is not known."""
    held = {column: next((figure for figure in figures[column] if figure.measure is not None), None)
            for column in COLUMNS}
    pairs = []
    for left, right in combinations(COLUMNS, 2):
        if held[left] is not None and held[right] is not None:
            why = em.why_not_added((held[left], held[right])) or "never_added"
        elif not (known[left] and known[right]):
            why = NOT_KNOWN
        else:
            why = "not_both_money"
        pairs.append({"left": left, "right": right, "do_not_add": why})
    return pairs


def document(deployment, wanted: Wanted, version=None) -> dict:
    """The four columns of ``deployment`` for the request ``wanted``, with the run of
    ``version`` (the scenario version it names, or ``None``) read for the third."""
    source = f"{JSON_SCHEMA}:{deployment.uuid}"
    columns, not_known = [], []
    figures: dict[str, list[em.Figure]] = {}
    for column in COLUMNS:
        if column == MODELED_LOSS:
            lines, figures[column], gaps = _modeled(version)
            not_known += gaps
        else:
            lines, figures[column] = [], []
            for name, line in LINES[column].items():
                parameter = wanted.stated[column].get(name)
                if parameter is None:
                    lines.append(_unknown(name, line.means, line.unit.value, NOBODY_SAID))
                    not_known.append(f"{TITLES[column]}, {name}: {NOT_KNOWN}: {NOBODY_SAID}")
                    continue
                entry, held = _stated(line, parameter, wanted, source)
                lines.append(entry)
                figures[column] += held
                not_known += [f"{TITLES[column]}, {f.label}: {f.why}" for f in held if f.measure is None]
                if entry["stale"]:
                    not_known.append(f"{TITLES[column]}, {name}: stale: fresh until {entry['fresh_until']}, "
                                     "before the period's last day")
        columns.append({"column": column, "title": TITLES[column], "means": MEANS[column],
                        "known": any(line["known"] for line in lines), "lines": lines})
    kinds = sorted({figure.kind for held in figures.values() for figure in held})
    made = {
        "schema": JSON_SCHEMA,
        "deployment": str(deployment.uuid),
        "period": {"start": wanted.start.isoformat(), "end": wanted.end.isoformat()},
        "status": core_status.AUDIT_INCOMPLETE if not_known else exposure_report.COMPLETE,
        "rules": dict(RULES),
        "columns": columns,
        "beside": _beside(figures, {column["column"]: column["known"] for column in columns}),
        "kinds": {kind: em.KIND_MEANS[kind] for kind in kinds},
        "standings": dict(em.STANDING_MEANS),
        "not_known": not_known,
    }
    made["digest"] = report.digest_of(made)
    return made
