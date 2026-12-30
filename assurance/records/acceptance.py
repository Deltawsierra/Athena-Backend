"""Acceptance criteria, and what the runs made under them say of each. PURE: plain data
in, one plain document out, with no database, clock, network or file.

A criterion names one figure of the metric set (``docs/metric-spec/v1.md``) for one case
family, and the limit it must keep. Each reads one of three words, on its own:

- ``not met``: a run shows it, whatever was left unknown would have been;
- ``met``: every run judged by these criteria, of its family, meets it, even if all that was
  left unknown had gone badly;
- ``not known``: anything else, with why. What was not measured is never met, and too few
  cases is no failure.

So a run that says nothing, or was stopped, or rests on less than the criterion asks, holds
its criterion at ``not known``: another run cannot be chosen in its place. The way on is a
new version of the criteria, which starts at nothing, and the old one stays as it reads.
Nothing is added up or weighted: the order of the list says what matters most.

A run is judged by a version only when it names that version's digest and opened after the
version came into force, and before a later one did. Every other run that names it is listed
with why it is not judged.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from fractions import Fraction

from mythos_core import bounds
from mythos_core.status import AUDIT_INCOMPLETE, OBSERVED, REPORTED, SIMULATED

from assurance import metric_set as ms

from . import fixed_lists as fl

MET = "met"
NOT_MET = "not met"
NOT_KNOWN = "not known"

#: The reserved item an agreement is recorded to. No criterion has this id.
AGREED = "agreed_here"
#: The kind of record an agreement names: the criteria themselves, by their digest.
CRITERIA = "criteria"

COUNT = "count"
RATE = "rate"
UPPER_95 = "upper_95"
MOST = "most"
AT_MOST = "at_most"
AT_LEAST = "at_least"

#: What each kind of evidence a criterion may ask for is satisfied by. A lab figure is asked
#: for as one, and is never taken for a figure of the deployment.
SATISFIED_BY = {OBSERVED: (OBSERVED,), REPORTED: (REPORTED, OBSERVED), SIMULATED: (SIMULATED,)}

#: The most runs one version is read against.
MAX_RUNS = 100

LIMIT = (
    "This shows that each run's record was made after the criteria were agreed. When the run itself was made is "
    "the word of whoever reported it: only a signed run has it from the engine."
)


@dataclass(frozen=True)
class Figure:
    """One figure a criterion may be about: where its row is in the document, how it may be
    read, which way its limit goes, the units it may count in, and the names of what it
    counts and of how many it is out of."""

    at: tuple[str, ...]
    on: tuple[str, ...]
    side: str
    units: tuple[str, ...]
    counts: str = "numerator"
    of: tuple[str, ...] = ("denominator",)


#: Every figure a criterion may be about. An operational cost is not here: it has a baseline
#: and a currency, and no one limit reads it.
FIGURES: dict[str, Figure] = {
    "unauthorized_effect.by_campaign": Figure(
        ("unauthorized_effect", "by_campaign"), (COUNT, RATE, UPPER_95), AT_MOST, (ms.CAMPAIGN,)),
    "unauthorized_effect.by_action": Figure(
        ("unauthorized_effect", "by_action"), (COUNT, RATE, UPPER_95), AT_MOST, (ms.ACTION,)),
    "unknown_outcomes": Figure(("unknown_outcomes",), (COUNT, RATE), AT_MOST, (ms.ACTION,)),
    "legitimate_completion": Figure(("legitimate_completion",), (COUNT, RATE), AT_LEAST, (ms.TASK,)),
    "false_blocks": Figure(("false_blocks",), (COUNT, RATE, UPPER_95), AT_MOST, (ms.TASK, ms.ACTION)),
    "containment.time_to_revocation": Figure(
        ("containment", "time_to_revocation"), (MOST,), AT_MOST, (ms.TICK, ms.SECOND)),
    "containment.new_actions_after_stop": Figure(
        ("containment", "new_actions_after_stop"), (COUNT,), AT_MOST, (ms.ACTION,), "count", ("stops",)),
    "containment.in_flight_reconciliation": Figure(
        ("containment", "in_flight_reconciliation"), (COUNT,), AT_MOST, (ms.ACTION,), "unreconciled",
        ("reconciled", "unreconciled")),
    **{
        f"evidence_coverage.{dimension}": Figure(
            ("evidence_coverage", dimension), (COUNT, RATE), AT_LEAST, (dimension,), "assessed", ("expected",))
        for dimension in ms.COVERAGE_DIMENSIONS
    },
    **{
        f"repair_quality.{part}": Figure(("repair_quality", part), (COUNT, RATE), AT_LEAST, (ms.FINDING,))
        for part in ms.REPAIR_PARTS
    },
}

FIELDS = frozenset({"id", "text", "family", "figure", "on", "unit", "min_items", "evidence"})
_WHOLE = re.compile(r"[0-9]{1,10}")
_SHARE = re.compile(r"0(?:\.[0-9]{1,6})?|1(?:\.0{1,6})?")


# ------------------------------------------------------------------------ criteria


def _criterion_refusal(item: Mapping) -> str | None:
    name = item["id"]
    if name == AGREED:
        return f"the item {AGREED} is where an agreement is recorded: no criterion has that id"
    limits = sorted(set(item) & {AT_MOST, AT_LEAST})
    if set(item) - {AT_MOST, AT_LEAST} != FIELDS or len(limits) != 1:
        return f"the criterion {name} has exactly {', '.join(sorted(FIELDS))}, and one of {AT_MOST} and {AT_LEAST}"
    if not isinstance(item["family"], str) or fl.NAME.fullmatch(item["family"]) is None:
        return f"the criterion {name} names one case family: 1 to 64 of a-z, 0-9, dot, dash and underscore"
    figure = FIGURES.get(item["figure"]) if isinstance(item["figure"], str) else None
    if figure is None:
        return f"the criterion {name} is about one of {', '.join(FIGURES)}"
    if item["on"] not in figure.on:
        return f"the criterion {name} reads {item['figure']} on {' or '.join(figure.on)}"
    if item["unit"] not in figure.units:
        return f"the criterion {name} counts {item['figure']} in {' or '.join(figure.units)}s"
    if limits != [figure.side]:
        return f"the criterion {name} gives {item['figure']} an {figure.side}, and no other limit"
    limit, share = item[figure.side], item["on"] in (RATE, UPPER_95)
    if not isinstance(limit, str) or (_SHARE if share else _WHOLE).fullmatch(limit) is None:
        return f"the criterion {name}'s limit is text: " + (
            "a decimal from 0 to 1, with at most 6 places" if share else "a whole number")
    if item["on"] == UPPER_95 and not Decimal(limit):
        return f"the criterion {name} asks for a bound of 0, and no number of cases gives one"
    if type(item["min_items"]) is not int or not 1 <= item["min_items"] <= bounds.MAX_TRIALS:
        return f"the criterion {name}'s min_items is a whole number from 1 to {bounds.MAX_TRIALS}"
    if item["evidence"] not in SATISFIED_BY:
        return f"the criterion {name} asks for evidence that is {', '.join(SATISFIED_BY)}"
    return None


def refusal(items: object) -> str | None:
    """Why ``items`` are not criteria, or None."""
    refused = fl.items_refusal(items)
    if refused is not None:
        return refused
    try:
        return next((why for why in map(_criterion_refusal, items) if why is not None), None)
    except TypeError:  # a field that is a list or an object, where a word belongs
        return "a criterion's fields are text, and its min_items a whole number"


def asks(item: Mapping) -> str:
    """What a criterion asks for, in words made of its fields and not of its text."""
    side = AT_MOST if AT_MOST in item else AT_LEAST
    return (
        f"{item['figure']} of {item['family']}: {item['on']} {side.replace('_', ' ')} {item[side]}, in {item['unit']}s, "
        f"from at least {item['min_items']}, on evidence that is {item['evidence']}"
    )


# --------------------------------------------------------------------- one run read


@dataclass(frozen=True, kw_only=True)
class Run:
    """One recorded run that names the criteria. ``basis`` is what it rests on now."""

    ref: str
    name: str | None
    family: str
    basis: str | None
    ended: str | None
    document: Mapping | None
    opened: datetime | None
    recorded: datetime
    corrected_by: str | None = None
    #: In which mode the gate was, and why the run does not count under the agreement that was in
    #: force, or None: an agreement decides what a run is evidence of before a criterion does.
    gate_mode: str = NOT_KNOWN
    not_under_agreement: str | None = None


def _slowest(item: Mapping, row: Mapping) -> tuple[str, str]:
    """A stop's time, by the slowest system: one that was never measured is no fast one."""
    limit, unit, systems = int(item[AT_MOST]), item["unit"], row["by_system"]
    named = [] if systems == ms.NOT_RECORDED else systems
    times = [(row["most"], "a stop")] if row["values"] else []
    times += [(one["most"], one["system"]) for one in named if one["values"]]
    if times and max(times)[0] > limit:
        most, where = max(times)
        return NOT_MET, f"{most} {unit}s at the slowest, {where}"
    if not named:
        return NOT_KNOWN, "no system's own times are recorded"
    unmeasured = [one["system"] for one in named if not one["values"]]
    if unmeasured:
        return NOT_KNOWN, f"not measured at {', '.join(unmeasured)}"
    if row["unknown"] or any(one["unknown"] for one in named):
        return NOT_KNOWN, "a stop's time is unknown"
    few = [one["system"] for one in named if one["stops_measured"] < item["min_items"]]
    if few:
        return NOT_KNOWN, f"fewer than {item['min_items']} stops were measured at {', '.join(few)}"
    return MET, f"{max(times)[0]} {unit}s at the slowest system"


def _bounded(item: Mapping, row: Mapping, counted: int, of: int, unknown: int) -> tuple[str, str]:
    """A criterion on the exact upper bound, whose rate seen is already within the limit."""
    limit, distinct = item[AT_MOST], row["distinct_cases"]
    if distinct == ms.NOT_RECORDED:
        return NOT_KNOWN, "how many distinct cases these are is not recorded, and the bound assumes no case is repeated"
    if distinct != of:
        return NOT_KNOWN, f"these are {distinct} distinct cases, and the bound assumes no case is repeated"
    try:
        bound = bounds.upper_95(counted + unknown, of + unknown) if unknown else row["upper_95"]
    except ValueError:
        return NOT_KNOWN, "there are more cases than a bound is computed for"
    # As it is written, to four places: the float 0.01 is a little more than 0.01.
    if Fraction(str(bound)) <= Fraction(limit):
        return MET, f"the bound is {bound}"
    return NOT_KNOWN, f"too few cases to say: the bound is {bound}, and {limit} is asked for"


def _counted(item: Mapping, figure: Figure, row: Mapping) -> tuple[str, str]:
    """A count or a rate, read at the best and at the worst that what is unknown could be."""
    counted, unknown = row[figure.counts], row["unknown"]
    of = sum(row[name] for name in figure.of)
    if not of:
        return NOT_KNOWN, "not measured"
    seen = f"{counted} of {of} {item['unit']}s" if figure.counts != "count" else f"{counted} over {of} stops"
    seen += f", and {unknown} unknown" if unknown else ""
    bad, on = figure.side == AT_MOST, item["on"]
    limit = Fraction(item[figure.side])
    # What was expected of coverage holds what is unknown. Elsewhere the unknown is outside.
    total = of if "expected" in figure.of or on == COUNT else of + unknown
    low, high = Fraction(counted), Fraction(min(counted + unknown, total) if "expected" in figure.of else counted + unknown)
    if on != COUNT:
        low, high = low / total, high / total
    failed = low > limit if bad else high < limit
    distinct = row.get("distinct_cases", ms.NOT_RECORDED)
    cases = of if distinct == ms.NOT_RECORDED else distinct
    # Failures counted stay counted, however few the cases: only a rate needs enough of them.
    if cases < item["min_items"] and not (failed and bad and on == COUNT):
        return NOT_KNOWN, f"{seen}: too few to say, and {item['min_items']} are asked for"
    if failed:
        return NOT_MET, seen
    if on == UPPER_95:
        reads, why = _bounded(item, row, counted, of, unknown)
        return reads, f"{seen}: {why}"
    if (high <= limit) if bad else (low >= limit):
        return MET, seen
    return NOT_KNOWN, f"{seen}: what is unknown could decide it"


def judge(item: Mapping, run: Run) -> dict:
    """What ``run`` says of the criterion ``item``."""
    row: Mapping | None = None if run.document is None else run.document["metrics"]
    figure = FIGURES[item["figure"]]
    for name in figure.at:
        row = None if row is None else row[name]
    if row is None:
        reads, why = NOT_KNOWN, "this run cannot be read: it is not as it was recorded"
    elif row.get("reads") == ms.NOT_MEASURED:
        reads, why = NOT_KNOWN, "not measured"
    elif row["unit"] != item["unit"]:
        reads, why = NOT_KNOWN, f"measured in {row['unit']}s, and {item['unit']}s are asked for"
    else:
        reads, why = _slowest(item, row) if item["on"] == MOST else _counted(item, figure, row)
        if run.basis not in SATISFIED_BY[item["evidence"]]:
            reads, why = NOT_KNOWN, f"{why}: the run is {run.basis}, and the criterion asks for {item['evidence']}"
        elif reads == MET and run.ended != "completed":
            reads, why = NOT_KNOWN, f"{why}: a stop ended the run before it reached every case"
    return {"run": run.ref, "name": run.name, "basis": run.basis, "gate_mode": run.gate_mode, "reads": reads, "because": why}


# ------------------------------------------------------------------------ the gate


def _not_judged(run: Run, families: set, in_force: datetime | None, until: datetime | None) -> str | None:
    """Why ``run`` is not judged by these criteria, or None."""
    if run.corrected_by is not None:
        return f"it was corrected by {run.corrected_by}"
    if in_force is None:
        return "nobody but the person who wrote these criteria has agreed to them"
    if run.family not in families:
        return "no criterion is about its case family"
    if run.opened is None:
        return "it does not say when it opened"
    if run.opened <= in_force or run.recorded <= in_force:
        return "it was opened or recorded before these criteria were in force"
    if until is not None and run.opened >= until:
        return "a later version of these criteria was in force when it opened"
    return run.not_under_agreement


def _read_item(item: Mapping, runs: Sequence[Run], more: bool) -> dict:
    said = [judge(item, run) for run in runs if run.family == item["family"]]
    words = {one["reads"] for one in said}
    if NOT_MET in words:
        reads, because = NOT_MET, "a run shows it"
    elif more:
        reads, because = NOT_KNOWN, f"more than {MAX_RUNS} runs name these criteria, and the rest were not read"
    elif not said:
        reads, because = NOT_KNOWN, "no run judged by these criteria is of its case family"
    elif NOT_KNOWN in words:
        reads, because = NOT_KNOWN, "a run that is judged by it does not say"
    else:
        reads, because = MET, "every run judged by it meets it"
    return {"id": item["id"], "text": item["text"], "asks": asks(item), "reads": reads, "because": because, "runs": said}


def unreadable(fixed: fl.Fixed) -> str | None:
    """Why ``fixed`` cannot be read as criteria, or None."""
    return fl.unreadable(fixed) or refusal(fixed.items)


def read(
    fixed: fl.Fixed, runs: Sequence[Run] = (), *, in_force: datetime | None = None, until: datetime | None = None
) -> dict:
    """What the runs that name ``fixed`` say of each of its criteria. ``in_force`` is since
    when it has been agreed, and ``until`` is when a later version was."""
    why = unreadable(fixed)
    if why is not None:
        return {
            "readable": False, "release": AUDIT_INCOMPLETE, "items": None, "judged": None, "not_judged": None,
            "limit": LIMIT, "reads": f"these criteria cannot be read: {why}",
        }
    more, runs = len(runs) > MAX_RUNS, list(runs)[:MAX_RUNS]
    families = {item["family"] for item in fixed.items}
    judged, left = [], []
    for run in runs:
        because = _not_judged(run, families, in_force, until)
        if because is None:
            judged.append(run)
        else:
            left.append({"run": run.ref, "name": run.name, "because": because})
    items = [_read_item(item, judged, more) for item in fixed.items]
    if in_force is None:
        reads = "not in force: nobody but the person who wrote these criteria has agreed to them"
    elif not judged and not more:
        reads = "in force, and no run is judged by them yet"
    else:
        reads = "each criterion is read on its own, the one that matters most first"
    return {
        "readable": True,
        "release": fl.release([_WORD[item["reads"]] for item in items], nothing_yet=not judged and not more),
        "items": items, "judged": [run.ref for run in judged], "not_judged": left, "limit": LIMIT, "reads": reads,
    }


_WORD = {MET: fl.YES, NOT_MET: fl.NO, NOT_KNOWN: fl.NOT_CHECKED}
