"""How often each event of a scenario comes, and how much the AI may do alone, as
the scenario's owner states it (``mythos.economics.scenario-occurrence/v1``). An event may
also state its frequency as three measured parts (:mod:`.frequency_evidence`).

A scenario has one frequency for all of its events: each time it occurs, every event
occurs. This statement says otherwise, for one scenario version, in two parts, either
of which may be left out:

- ``events``: for an event, ITS OWN frequency (a range, a source, a count distribution
  of events a year: exactly the form the scenario's frequency has), or the event it
  ``comes_with``: always, or in a stated ``share`` of that event's cases (a ratio with
  a range and a source). An event that states nothing comes at the scenario's
  frequency, together with every other event that states nothing.
- ``oversight``: how much the AI may do alone (:data:`LEVELS`, in plain words), chosen
  by the scenario's owner with a source, and the level the stated frequencies already
  hold for (``stated_at``). The run multiplies every stated frequency by a factor
  drawn from a RANGE, once per simulated year. The starting range is
  :data:`STUDY`'s; the owner may state another with its source.

Refused, each with its code (:data:`REFUSALS`): an event the scenario has not, an event
stated twice, one that states a frequency of its own AND comes with another (its loss
would be counted twice), events that come with each other in a circle, a level that is
not one of the four, a level without a source, a factor below one, and a statement
that states nothing.

It does not say what an approval saves in money as a fact: the study shows no cause,
and the two middle levels are an assumption of this module (:data:`BETWEEN`).

Pure: no Django, no database, no numpy (a stated distribution is read through the
parameter set's reader, which imports the simulation's engine only then).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from fractions import Fraction
from types import MappingProxyType

from . import parameter_set as pset
from .parameters import Parameter, ParameterRefused, Unit, check_source_type
from .provenance import SourceType

SCHEMA = "mythos.economics.scenario-occurrence/v1"
#: The version of what a run does with a statement; in the versions of such a run only.
VERSION = "mythos.economics.occurrence/v1"
MAX_EVENTS = 200

OWN = "own_frequency"
TOGETHER = "together"
WITH_SCENARIO = "scenario_frequency"
IN_PARTS = "measured_parts"

APPROVES_EACH = "approves_each_step"
APPROVES_COSTLY = "approves_what_is_costly"
CAN_STOP = "can_stop_it"
NOBODY = "nobody_looks"
#: The levels, from the least the AI may do alone to the most, in plain words.
LEVELS: Mapping[str, str] = MappingProxyType({
    APPROVES_EACH: "a person approves each step",
    APPROVES_COSTLY: "a person approves what is costly",
    CAN_STOP: "a person can stop it",
    NOBODY: "nobody looks",
})
ORDER = tuple(LEVELS)
#: Where each level lies between the study's two ends: the factor's exponent.
WEIGHTS: Mapping[str, Fraction] = MappingProxyType({key: Fraction(i, 3) for i, key in enumerate(ORDER)})
ENDS = frozenset({APPROVES_EACH, NOBODY})
AT_AN_END = "one of the two ends the study compared"
BETWEEN = (
    "an assumption, not a finding: the study compared two ends only, and this level is placed between them in equal "
    "steps (the factor to the power of one third, or two thirds)"
)
IF = "if the study holds here"

FACTOR = "oversight.factor"
#: The study the starting range rests on, and what it does not show, kept beside it. It
#: compared the share of FAILURES that turned into harm, P(harm | failure, automation
#: level), and not how often harm comes: read at its source, the abstract gives 5.76, with
#: a bootstrap 95 percent interval of 1.53 to 8.37 (Fisher's exact test, p = 0.015).
STUDY: Mapping[str, object] = MappingProxyType({
    "title": "Quantifying Automation Risk in Financial AI: A Probabilistic Decomposition of Failure, Harm, and Severity",
    "where": "a workshop of ICLR 2026",
    "address": "https://openreview.net/forum?id=FFgKOHOcpl",
    "incidents": 203,
    "years": "1998 to 2025",
    "finding": "a failure turned into harm 5.76 times as often with high automation as with human supervision",
    "what_it_measures": "the share of failures that turned into harm, at each level of automation",
    "times_as_often": "5.76",
    "low": "1.53",
    "high": "8.37",
    "does_not_show": (
        "that automation is the cause: the study is exploratory",
        "how often an AI fails: it looks at incidents that were reported, in finance, sorted by keywords",
        ("that the factor holds in full everywhere: it cannot where more than about one failure in six already turns into "
         "harm under supervision, because a share cannot exceed one"),
        "anything about this system, or about the levels between its two ends",
    ),
})

REFUSALS: Mapping[str, str] = MappingProxyType({
    "occurrence_empty": "a statement gives events their own timing, or a level of oversight, or both",
    "occurrence_event_unknown": "a statement names only events of its scenario version",
    "occurrence_event_twice": "each event is stated once",
    "occurrence_counted_twice": (
        "an event states a frequency of its own OR the event it comes with, never both: its loss would be counted twice"
    ),
    "occurrence_circle": "events that come with each other in a circle never begin",
    "occurrence_frequency_missing": (
        "an event that states nothing comes at the scenario's frequency, and the scenario states none: state how often "
        "it comes (an unknown frequency is never zero)"
    ),
    "occurrence_frequency_unread": "every event states how it comes: the scenario's own frequency would be read by none",
    "occurrence_counts_given": (
        "a portfolio draws one count a year for a whole scenario: it does not yet total a scenario whose events come at "
        "frequencies of their own, or that states a level of oversight"
    ),
    "oversight_level_unrecognised": f"a level is one of {', '.join(ORDER)}",
    "oversight_source_missing": "the level is chosen with a source: what shows that the AI runs at it",
    "oversight_factor_below_one": "the factor is at least one: more left to the AI never makes harm rarer",
})


class OccurrenceRefused(ParameterRefused):
    """A refused statement. ``code`` is one of :data:`REFUSALS` (or a parameter's);
    ``str()`` is its message."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        ValueError.__init__(self, f"{code}: {REFUSALS[code]}" + (f" ({detail})" if detail else ""))


def frequency_name(event_key: str) -> str:
    return f"frequency:{event_key}"


def share_name(event_key: str) -> str:
    return f"share:{event_key}"


@dataclass(frozen=True)
class Timing:
    """How one event comes: at its ``frequency``, or with ``comes_with`` (in ``share``
    of its cases; always where ``share`` is ``None``), or at the product of its three
    ``parts`` (:mod:`.frequency_evidence`): attempts a year, the share that succeeds and
    the share of those that does harm."""

    event_key: str
    frequency: Parameter | None = None
    comes_with: str | None = None
    share: Parameter | None = None
    parts: tuple[Parameter, Parameter, Parameter] | None = None


@dataclass(frozen=True)
class Oversight:
    level: str
    stated_at: str
    factor: Parameter
    from_study: bool

    @property
    def moves(self) -> bool:
        """Whether the level changes the stated frequency at all."""
        return self.level != self.stated_at


@dataclass(frozen=True)
class Occurrence:
    """A whole statement: ``document`` is its one spelling, ``digest`` that spelling's."""

    timings: tuple[Timing, ...]
    oversight: Oversight | None
    distributions: Mapping[str, dict] = field(default_factory=dict)
    document: Mapping = field(default_factory=dict)

    @property
    def digest(self) -> str:
        return digest_of(self.document)

    def parameters(self) -> list[Parameter]:
        found = [p for t in self.timings for p in (t.frequency, t.share, *(t.parts or ())) if p is not None]
        return found + ([self.oversight.factor] if self.oversight is not None else [])

    def reads_scenario_frequency(self, event_keys) -> bool:
        """Whether any of ``event_keys`` states nothing, and so comes at the scenario's."""
        return bool(set(event_keys) - {t.event_key for t in self.timings})


def digest_of(document: Mapping) -> str:
    text = json.dumps(dict(document), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()


def _entry(entry, name: str, unit: Unit, path: str, distributions: dict) -> tuple[Parameter, dict]:
    """``entry`` as the parameter ``name``, and its one stored spelling."""
    if not isinstance(entry, dict):
        raise ParameterRefused("field_malformed", f"{path} is not an object")
    entry = {k: v for k, v in entry.items() if not (k in ("fresh_until", "distribution") and v is None)}
    parameter = pset._parameter(name, unit, entry, path)
    stated = pset.stated_distribution(entry, path)
    if stated is not None:
        distributions[name] = stated
    return parameter, {
        "unit": unit.value,
        "low": Parameter.text(parameter.low), "base": Parameter.text(parameter.base), "high": Parameter.text(parameter.high),
        "source_type": parameter.source_type.value,
        "evidence_ref": parameter.evidence_ref,
        "effective_date": parameter.effective_date.isoformat(),
        "fresh_until": parameter.fresh_until.isoformat() if parameter.fresh_until else None,
        "distribution": stated,
    }


def _key(value, path: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[^\s/][^/]{0,254}", value):
        raise ParameterRefused("field_malformed", f"{path} is an event's key")
    return value


def _timing(item, path: str, distributions: dict) -> tuple[Timing, dict]:
    item = pset._object(item, path, frozenset({"event_key"}), frozenset({"frequency", "comes_with", "share"}))
    key = _key(item["event_key"], f"{path}.event_key")
    frequency, other, share = item.get("frequency"), item.get("comes_with"), item.get("share")
    if frequency is not None and other is not None:
        raise OccurrenceRefused("occurrence_counted_twice", key)
    if (frequency is None and other is None) or (share is not None and other is None):
        raise ParameterRefused("field_missing", f"{path}: a frequency, or comes_with (with or without a share)")
    if frequency is not None:
        parameter, entry = _entry(frequency, frequency_name(key), Unit.COUNT, f"{path}.frequency", distributions)
        if entry["distribution"] is None:
            raise ParameterRefused("field_missing", f"{path}.frequency: a frequency states its count distribution")
        return Timing(key, frequency=parameter), {"event_key": key, "frequency": entry}
    other = _key(other, f"{path}.comes_with")
    parameter = entry = None
    if share is not None:
        parameter, entry = _entry(share, share_name(key), Unit.RATIO, f"{path}.share", distributions)
    return Timing(key, comes_with=other, share=parameter), {"event_key": key, "comes_with": other, "share": entry}


def study_factor(effective: date) -> Parameter:
    """The factor's starting range, as an ESTIMATE for this system: what a study found
    elsewhere is a guess here, and lowers the grade as one."""
    return Parameter(
        name=FACTOR, unit=Unit.COUNT, source_type=SourceType.EXPERT_ESTIMATE,
        low=Decimal(STUDY["low"]), base=Decimal(STUDY["times_as_often"]), high=Decimal(STUDY["high"]),
        evidence_ref=f"{STUDY['title']}, {STUDY['address']}: {STUDY['finding']}, exploratory",
        effective_date=effective,
    )


def _oversight(body, distributions: dict) -> tuple[Oversight, dict]:
    path = "oversight"
    body = pset._object(body, path, frozenset({"level", "stated_at", "source_type", "evidence_ref", "effective_date"}),
                        frozenset({"factor"}))
    for name in ("level", "stated_at"):
        if not isinstance(body[name], str) or body[name] not in LEVELS:
            raise OccurrenceRefused("oversight_level_unrecognised", f"{path}.{name}: {body[name]!r}")
    evidence = body["evidence_ref"]
    if not isinstance(evidence, str) or not evidence.strip() or len(evidence) > pset.EVIDENCE_REF_MAX:
        raise OccurrenceRefused("oversight_source_missing", f"{path}.evidence_ref")
    source = check_source_type(body["source_type"])
    effective = pset._date(body["effective_date"], f"{path}.effective_date")
    entry = None
    if body.get("factor") is None:
        factor = study_factor(effective)
    else:
        factor, entry = _entry(body["factor"], FACTOR, Unit.COUNT, f"{path}.factor", distributions)
        if factor.low < 1:
            raise OccurrenceRefused("oversight_factor_below_one", Parameter.text(factor.low))
    document = {
        "level": body["level"], "stated_at": body["stated_at"], "source_type": source.value, "evidence_ref": evidence,
        "effective_date": effective.isoformat(), "factor": entry,
    }
    return Oversight(body["level"], body["stated_at"], factor, entry is None), document


def order_of(event_keys, timings) -> list[str]:
    """``event_keys``, each after the event it comes with; refused where the statement
    names an event that is not among them, or runs in a circle."""
    keys = list(event_keys)
    stated = {t.event_key: t for t in timings}
    unknown = sorted({k for t in timings for k in (t.event_key, t.comes_with) if k is not None} - set(keys))
    if unknown:
        raise OccurrenceRefused("occurrence_event_unknown", ", ".join(unknown))
    placed: list[str] = []
    waiting = keys
    while waiting:
        ready = [k for k in waiting if k not in stated or stated[k].comes_with is None or stated[k].comes_with in placed]
        if not ready:
            raise OccurrenceRefused("occurrence_circle", ", ".join(sorted(waiting)))
        placed += ready
        waiting = [k for k in waiting if k not in ready]
    return placed


def parse(body) -> Occurrence:
    """The statement ``body`` gives, held to every rule of its form, or refused.
    Whether its events are the scenario's is :func:`order_of`'s."""
    body = pset._object(body, "body", frozenset(), frozenset({"schema", "events", "oversight"}))
    if body.get("schema", SCHEMA) != SCHEMA:
        raise ParameterRefused("field_malformed", f"schema is {SCHEMA}")
    items = body.get("events") or []
    if not isinstance(items, list) or len(items) > MAX_EVENTS:
        raise ParameterRefused("field_malformed", f"events is a list of at most {MAX_EVENTS}")
    distributions: dict[str, dict] = {}
    parsed = sorted((_timing(item, f"events[{i}]", distributions) for i, item in enumerate(items)),
                    key=lambda pair: pair[0].event_key)
    keys = [timing.event_key for timing, _ in parsed]
    if len(set(keys)) != len(keys):
        raise OccurrenceRefused("occurrence_event_twice", ", ".join(sorted({k for k in keys if keys.count(k) > 1})))
    oversight = entry = None
    if body.get("oversight") is not None:
        oversight, entry = _oversight(body["oversight"], distributions)
    if not parsed and oversight is None:
        raise OccurrenceRefused("occurrence_empty")
    document = {"schema": SCHEMA, "events": [item for _, item in parsed], "oversight": entry}
    return Occurrence(tuple(timing for timing, _ in parsed), oversight, MappingProxyType(distributions), document)


__all__ = [
    "FACTOR", "IF", "LEVELS", "ORDER", "REFUSALS", "SCHEMA", "STUDY", "VERSION", "WEIGHTS",
    "Occurrence", "OccurrenceRefused", "Oversight", "Timing", "digest_of", "order_of", "parse", "study_factor",
]
