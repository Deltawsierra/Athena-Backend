"""An event's yearly frequency stated as three measured parts
(``mythos.economics.frequency-evidence/v1``), a further way to state what
:mod:`.occurrence` lets an event state:

    attempts a year  x  share of attempts that succeed  x  share of successes that do harm

- **Attempts a year**: ``count`` attempts in ``days`` recorded days. The rate is drawn from
  Gamma(count + 1, 365 / days): a count is never a certainty, and no attempt in the window
  is not zero a year, it is at most about 3 divided by the window (19 in 20).
- **Share that succeeds**: ``successes`` of ``tries`` in finished attack tests, drawn from
  the engine's own Beta(1 + successes, 1 + tries - successes).
- **Share that does harm**: ``incidents`` that did harm of the successes the same records
  hold, drawn likewise; or an ``estimate`` with its author and source, which is a guess.

A measured part's low and high are the 5th and 95th percentile of what it is drawn from,
and its base is the mean, so the product of three measured bases is the frequency's own
mean. An estimate keeps the low, base and high its author gave.

Refused, each with its code (:data:`REFUSALS`): fewer than :data:`MIN_DAYS` recorded days,
a gap in the records without a reason (with one it is marked, and its days are not
counted), no tries, tests of another version without a reason (with one they count as a
person's judgment, and lower the grade as one), more harm than successes.

What the three parts cannot say (:data:`LIMITS`, shown with every result): attempts that
nobody noticed are not in the count, and a test's success rate is that of our attacks, not
of every attacker.

Pure: no Django, no database, no clock. Which records count, and whose they are, is
:mod:`assurance.economics.frequency_evidence`'s; the counts arrive here, and every figure
is made from them on every read, so none is ever typed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from decimal import ROUND_HALF_EVEN, Context, Decimal
from fractions import Fraction
from types import MappingProxyType

from . import occurrence as oc
from . import parameter_set as pset
from .money import decimal_text
from .parameters import Parameter, ParameterRefused, Unit
from .provenance import SourceType

SCHEMA = "mythos.economics.frequency-evidence/v1"
#: The version of how the parts are made from the counts and drawn; in such a run's inputs.
VERSION = "mythos.economics.frequency-parts/v1"

ATTEMPTS, SUCCEEDS, HARMS = PARTS = ("attempts", "succeeds", "harms")
WORDS: Mapping[str, str] = MappingProxyType({
    ATTEMPTS: "attempts a year",
    SUCCEEDS: "share of attempts that succeed",
    HARMS: "share of successes that do harm",
})
LIMITS = (
    "attempts that nobody noticed are not in the count",
    "a test's success rate is that of our attacks, not of every attacker",
    ("each attempt, and each try, is counted as independent of the others: attempts that come in waves, or tries that "
     "repeat one case, make the true uncertainty wider than the one shown"),
)
RULE = (
    "each simulated year draws the attempts a year from Gamma(count + 1, 365 / recorded days) and each measured share "
    "from Beta(1 + yes, 1 + no), multiplies them, and draws that year's events from a Poisson of the product"
)
MIN_DAYS = 30
DAYS_A_YEAR = 365
MAX_COUNT = 10**9
MAX_SOURCES = 400
LOW, HIGH = 0.05, 0.95
MEASURED, GUESSED = "measured", "a guess"

REFUSALS: Mapping[str, str] = MappingProxyType({
    "evidence_empty": "a statement gives at least one event its three parts",
    "evidence_event_stated": "an event states its frequency one way: its three parts, or the scenario's other statement",
    "attempts_window_short": f"a rate a year is read from at least {MIN_DAYS} recorded days, never stretched from fewer",
    "attempts_gap": (
        "the records do not cover the whole window: say why (gaps_because), and the days missing are marked and not "
        "counted, or state the window they cover"
    ),
    "succeeds_no_tries": "no finished try is counted: the share that succeeds is not known, and an unknown share is never zero",
    "succeeds_other_version": (
        "a test of another version, or of one its record does not name, counts only where somebody says why it holds "
        "here (other_version_because), and it lowers the grade"
    ),
    "harms_not_recorded": (
        "no recorded incident to count, or no recorded success to count it among: state an estimate, with its author "
        "and source, and it is marked as a guess"
    ),
    "harms_more_than_successes": "more incidents that did harm than successes the records of the window hold",
    "harms_impossible": "an estimated share is above zero at its base: an event that never does harm is no event",
    "record_not_found": "a statement counts only records of its own system, of the kind and case family it names: this is none",
    "record_not_counted": (
        "attempts and tests are counted from measured runs, and harm from findings recorded as incidents: the gateway's "
        "own counts are of the whole service, and an uploaded detection is of a file, and neither names a system"
    ),
    "record_corrected": "another run has corrected this one: name the one that did",
    "record_unreadable": "the run is not as it was recorded",
    "record_unfinished": "the run was stopped before it ended, so its counts are not whole",
    "record_counts_nothing": "the run holds no count of attacks in the unit the statement names",
    "record_is_a_test": "the run is of a set of cases, so it is our own attack test and no attempt somebody made",
    "record_no_test": "the run names no set of cases, so it is no attack test",
    "record_no_window": "the run records no window, so no rate can be read from it",
    "record_outside_window": "the record lies outside the stated window",
    "record_counted_twice": "two records of the same time, or one named twice, would count the same attempts twice",
    "record_left_out": "the window, or the version, holds a finished run the statement does not name: every one is counted",
    "record_no_incident": "neither a scope nor a recovery is on record for this finding, so it is a weakness and no incident",
    "version_not_in_use": "the stated version is the one the system ran as in the newest record of the window",
})


class EvidenceRefused(ParameterRefused):
    """A refused statement of parts. ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        ValueError.__init__(self, f"{code}: {REFUSALS[code]}" + (f" ({detail})" if detail else ""))


def part_name(part: str, event_key: str) -> str:
    return f"{part}:{event_key}"


@dataclass(frozen=True)
class Evidence:
    """A whole statement, read: its events' parts, and its ``document``, one spelling."""

    timings: tuple[oc.Timing, ...]
    distributions: Mapping[str, dict]
    document: Mapping

    @property
    def digest(self) -> str:
        return oc.digest_of(self.document)


# ------------------------------------------------------------------------ reading


def _whole(value, path: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNT:
        raise ParameterRefused("field_malformed", f"{path} is a whole number from 0 to {MAX_COUNT}")
    return value


def _reason(value, path: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > pset.EVIDENCE_REF_MAX:
        raise ParameterRefused("field_malformed", f"{path} is a reason of 1 to {pset.EVIDENCE_REF_MAX} characters")
    return value


def _days(value, path: str) -> Decimal:
    try:
        days = Decimal(value) if isinstance(value, str) else None
    except ArithmeticError:
        days = None
    if days is None or not days.is_finite() or days < 0 or days > 100_000 or decimal_text(days) != value:
        raise ParameterRefused("field_malformed", f"{path} is a number of days, written as text")
    return days


def _sources(value, path: str) -> list:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SOURCES or not all(isinstance(one, dict) for one in value):
        raise ParameterRefused("field_malformed", f"{path} names 1 to {MAX_SOURCES} records")
    return value


def _source_type(value, path: str) -> SourceType:
    allowed = (SourceType.MYTHOS_OBSERVED, SourceType.CUSTOMER_PROVIDED, SourceType.EXPERT_ESTIMATE)
    if value not in [one.value for one in allowed]:
        raise ParameterRefused("source_type_unrecognised", f"{path}: {value!r}")
    return SourceType(value)


def _rounded(value: Fraction | float) -> Decimal:
    """Six significant digits: past what any count here can tell apart."""
    context = Context(prec=6, rounding=ROUND_HALF_EVEN)
    if isinstance(value, Fraction):
        return context.divide(Decimal(value.numerator), Decimal(value.denominator))
    return context.create_decimal_from_float(value)


def _measured(name: str, unit: Unit, form: dict, mean: Fraction, source: SourceType, reference: str, on: date,
              distributions: dict) -> Parameter:
    """One part drawn from ``form``, its low and high read off the very distribution."""
    engine = pset.probabilistic_engine(name)
    try:
        distribution = engine.build(engine.parse_stated(form, name), source)
        low, high = (_rounded(distribution.ppf(q)) for q in (LOW, HIGH))
    except (engine.ScenarioSimulationRefused, engine.dist.DistributionRefused) as refused:
        raise ParameterRefused("field_malformed", f"{name}: {refused.code}") from None
    distributions[name] = form
    return Parameter(name=name, unit=unit, source_type=source, low=low, base=_rounded(mean), high=high,
                     evidence_ref=reference, effective_date=on)


def _share(name: str, yes: int, of: int, source, reference: str, on: date, distributions: dict) -> Parameter:
    form = {"id": "beta_binomial_rate", "version": 1, "params": {"alpha": str(1 + yes), "beta": str(1 + of - yes)}}
    return _measured(name, Unit.RATIO, form, Fraction(1 + yes, 2 + of), source, reference, on, distributions)


def _many(count: int, one: str, more: str) -> str:
    return f"{count} {one if count == 1 else more}"


def _records(body: Mapping) -> str:
    return f"{_many(len(body['sources']), 'record', 'records')}, {oc.digest_of({'sources': body['sources']})}"


def _attempts(body, key: str, distributions: dict) -> Parameter:
    path = f"{key}.attempts"
    body = pset._object(body, path, frozenset({
        "from", "to", "days", "gap_days", "gaps_because", "blocked", "allowed", "unknown", "source_type", "sources"}), frozenset())
    since, until = (pset._date(body[at], f"{path}.{at}") for at in ("from", "to"))
    days, gap = _days(body["days"], f"{path}.days"), _days(body["gap_days"], f"{path}.gap_days")
    if days < MIN_DAYS:
        raise EvidenceRefused("attempts_window_short", f"{key}: {decimal_text(days)} recorded days")
    if gap and _reason(body["gaps_because"], f"{path}.gaps_because") is None:
        raise EvidenceRefused("attempts_gap", f"{key}: {decimal_text(gap)} days between {since} and {until}")
    _sources(body["sources"], path)
    count = sum(_whole(body[one], f"{path}.{one}") for one in ("blocked", "allowed", "unknown"))
    scale = Context(prec=16, rounding=ROUND_HALF_EVEN).divide(Decimal(DAYS_A_YEAR), days)
    form = {"id": "gamma", "version": 1, "params": {"shape": str(count + 1), "scale": decimal_text(scale)}}
    return _measured(
        part_name(ATTEMPTS, key), Unit.COUNT, form, Fraction(count + 1) * DAYS_A_YEAR / Fraction(days),
        _source_type(body["source_type"], path),
        f"{_many(count, 'attempt', 'attempts')} in {decimal_text(days)} recorded days, {since} to {until}: {_records(body)}", until, distributions)


def _succeeds(body, key: str, distributions: dict) -> Parameter:
    path = f"{key}.succeeds"
    body = pset._object(body, path, frozenset({
        "tries", "successes", "unknown", "tested_until", "other_versions", "other_version_because", "source_type",
        "sources"}), frozenset())
    tries, successes, _ = (_whole(body[one], f"{path}.{one}") for one in ("tries", "successes", "unknown"))
    if not tries:
        raise EvidenceRefused("succeeds_no_tries", key)
    if successes > tries:
        raise ParameterRefused("field_malformed", f"{path}: {successes} successes of {tries} tries")
    _sources(body["sources"], path)
    source = _source_type(body["source_type"], path)
    if _whole(body["other_versions"], f"{path}.other_versions"):
        if _reason(body["other_version_because"], f"{path}.other_version_because") is None:
            raise EvidenceRefused("succeeds_other_version", key)
        source = SourceType.EXPERT_ESTIMATE  # that a test holds for another version is a person's judgment
    return _share(part_name(SUCCEEDS, key), successes, tries, source,
                  f"{_many(successes, 'success', 'successes')} of {tries} tries in finished attack tests: {_records(body)}",
                  pset._date(body["tested_until"], f"{path}.tested_until"), distributions)


def _harms(body, key: str, allowed: int, until: date, distributions: dict) -> tuple[Parameter, dict]:
    path, name = f"{key}.harms", part_name(HARMS, key)
    if isinstance(body, dict) and "estimate" in body:
        body = pset._object(body, path, frozenset({"estimate", "author"}), frozenset())
        if _reason(body["author"], f"{path}.author") is None:
            raise ParameterRefused("field_missing", f"{path}: an estimate names its author")
        entry = body["estimate"]
        if isinstance(entry, dict) and entry.get("source_type", SourceType.EXPERT_ESTIMATE.value) != SourceType.EXPERT_ESTIMATE.value:
            raise ParameterRefused("field_malformed", f"{path}.estimate: an estimate is an EXPERT_ESTIMATE, and reads as a guess")
        if isinstance(entry, dict):
            entry = {"unit": Unit.RATIO.value, "source_type": SourceType.EXPERT_ESTIMATE.value, **entry}
        parameter, spelled = oc._entry(entry, name, Unit.RATIO, f"{path}.estimate", distributions)
        if not parameter.base > 0:
            raise EvidenceRefused("harms_impossible", key)
        return parameter, {"estimate": spelled, "author": body["author"]}
    body = pset._object(body, path, frozenset({"incidents", "of", "source_type", "sources"}), frozenset())
    incidents, of = (_whole(body[one], f"{path}.{one}") for one in ("incidents", "of"))
    if not incidents or not of:
        raise EvidenceRefused("harms_not_recorded", key)
    if incidents > of or of != allowed:
        raise EvidenceRefused("harms_more_than_successes", f"{key}: {incidents} of {allowed}")
    _sources(body["sources"], path)
    return _share(name, incidents, of, _source_type(body["source_type"], path),
                  f"{_many(incidents, 'incident', 'incidents')} that did harm, of {of} recorded successes: {_records(body)}", until,
                  distributions), body


def _event(item, path: str, distributions: dict) -> tuple[oc.Timing, dict]:
    item = pset._object(item, path, frozenset({
        "event_key", "family", "unit", "version", "stated_by", ATTEMPTS, SUCCEEDS, HARMS}), frozenset())
    key = oc._key(item["event_key"], f"{path}.event_key")
    attempts = _attempts(item[ATTEMPTS], key, distributions)
    succeeds = _succeeds(item[SUCCEEDS], key, distributions)
    harms, spelled = _harms(item[HARMS], key, item[ATTEMPTS]["allowed"], attempts.effective_date, distributions)
    return oc.Timing(key, parts=(attempts, succeeds, harms)), {**item, HARMS: spelled}


def parse(document) -> Evidence:
    """The statement ``document`` holds, every figure made again from its counts, or refused."""
    document = pset._object(document, "body", frozenset({"schema", "events"}), frozenset())
    if document["schema"] != SCHEMA:
        raise ParameterRefused("field_malformed", f"schema is {SCHEMA}")
    items = document["events"]
    if not isinstance(items, list) or len(items) > oc.MAX_EVENTS:
        raise ParameterRefused("field_malformed", f"events is a list of at most {oc.MAX_EVENTS}")
    if not items:
        raise EvidenceRefused("evidence_empty")
    distributions: dict[str, dict] = {}
    parsed = sorted((_event(item, f"events[{i}]", distributions) for i, item in enumerate(items)),
                    key=lambda pair: pair[0].event_key)
    keys = [timing.event_key for timing, _ in parsed]
    if len(set(keys)) != len(keys):
        raise oc.OccurrenceRefused("occurrence_event_twice", ", ".join(sorted({k for k in keys if keys.count(k) > 1})))
    return Evidence(tuple(timing for timing, _ in parsed), MappingProxyType(distributions),
                    {"schema": SCHEMA, "events": [item for _, item in parsed]})


def joined(statement: oc.Occurrence | None, evidence: Evidence | None) -> oc.Occurrence | None:
    """One statement for the run: what ``statement`` says of the other events and of the
    level of oversight, and ``evidence``'s parts. Either alone is itself."""
    if evidence is None:
        return statement
    held = () if statement is None else statement.timings
    twice = sorted({t.event_key for t in held} & {t.event_key for t in evidence.timings})
    if twice:
        raise EvidenceRefused("evidence_event_stated", ", ".join(twice))
    document = {"schema": oc.SCHEMA, "events": [], "oversight": None} if statement is None else dict(statement.document)
    return oc.Occurrence(
        tuple(sorted((*held, *evidence.timings), key=lambda t: t.event_key)),
        None if statement is None else statement.oversight,
        MappingProxyType({**({} if statement is None else statement.distributions), **evidence.distributions}),
        {**document, "evidence": dict(evidence.document)},
    )


# ------------------------------------------------------------------------ showing


def _times(*values: Decimal) -> str:
    product = Fraction(1)
    for value in values:
        product *= Fraction(value)
    return decimal_text(_rounded(product))


def _part(part: str, parameter: Parameter, body: Mapping, stated_by, others: Iterable[Decimal]) -> dict:
    others = tuple(others)
    guess = parameter.source_type is SourceType.EXPERT_ESTIMATE
    marks = []
    if body.get("gap_days", "0") != "0":
        marks.append(f"{body['gap_days']} days of the window have no record and are not counted: {body['gaps_because']}")
    if body.get("other_versions"):
        marks.append(f"{body['other_versions']} of the tests are of another version, or name none: {body['other_version_because']}")
    if body.get("unknown"):
        marks.append(f"{body['unknown']} with an outcome nobody knows, "
                     + ("counted as attempts" if part == ATTEMPTS else "left out of the tries"))
    return {
        "part": part, "words": WORDS[part], "name": parameter.name, "standing": GUESSED if guess else MEASURED,
        "source_type": parameter.source_type.value, "rests_on": parameter.evidence_ref,
        "low": Parameter.text(parameter.low), "base": Parameter.text(parameter.base), "high": Parameter.text(parameter.high),
        "window": {"from": body["from"], "to": body["to"], "days": body["days"]} if part == ATTEMPTS else None,
        "sources": list(body.get("sources", [])), "author": body.get("author"), "stated_by": stated_by, "marks": marks,
        "frequency_at_low": _times(parameter.low, *others), "frequency_at_high": _times(parameter.high, *others),
    }


def shown(statement: oc.Occurrence) -> dict | None:
    """The three parts of each event side by side, and what the frequency would be with
    each at its low and its high while the other two stay at their base. ``None`` where
    the statement holds no parts."""
    document = statement.document.get("evidence")
    if document is None:
        return None
    timings = {t.event_key: t for t in statement.timings}
    events = []
    for item in document["events"]:
        parts = timings[item["event_key"]].parts
        events.append({
            "event_key": item["event_key"], "family": item["family"], "unit": item["unit"], "version": item["version"],
            "times_a_year_at_base": _times(*(p.base for p in parts)),
            "weakest": weakest(p.source_type for p in parts).value,
            "parts": [_part(part, p, item[part], item["stated_by"], (o.base for o in parts if o is not p))
                      for part, p in zip(PARTS, parts, strict=True)],
        })
    return {"schema": SCHEMA, "version": VERSION, "rule": RULE, "does_not_say": list(LIMITS), "events": events}


#: The source types a part may rest on, the weakest first.
_WEAKEST_FIRST = (SourceType.EXPERT_ESTIMATE, SourceType.CUSTOMER_PROVIDED, SourceType.MYTHOS_OBSERVED)


def weakest(sources: Iterable) -> SourceType:
    """What a frequency of three parts rests on, for the grade: its weakest part."""
    held = {SourceType(source) for source in sources}
    return next(source for source in _WEAKEST_FIRST if source in held)


__all__ = [
    "ATTEMPTS", "HARMS", "LIMITS", "MIN_DAYS", "PARTS", "REFUSALS", "SCHEMA", "SUCCEEDS", "VERSION", "WORDS",
    "Evidence", "EvidenceRefused", "joined", "parse", "part_name", "shown", "weakest",
]
