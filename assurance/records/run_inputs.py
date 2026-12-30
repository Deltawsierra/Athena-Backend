"""What a run measured, as it is posted, and the metric-set document it makes. PURE: plain
data in, a document out, with no database, clock, network or file.

A run is posted as its counts (``mythos.measured-run/v1``) and never as a figure: every
rate, bound and sentence is what :func:`assurance.metric_set.build` makes of them
(``docs/metric-spec/v1.md``). Exactly these fields, no more, at every level:

- ``schema``, ``deployment`` (this backend's uuid for it), ``run`` (the run's own name);
- ``family``: the one case family the run was of;
- ``setting``: ``lab`` or ``deployment``, where the run was made;
- ``ended``: ``completed``, or ``stopped`` for one a stop ended. The cases a stopped run
  did not reach are unknown, so a stopped run that names no unknown is refused;
- ``criteria``: the ``content_digest`` of the criteria the run was made under, or ``""``;
- ``header``: the metric set's header, a value left out being one not recorded. Its two
  window instants are ``YYYY-MM-DDTHH:MM:SS.ffffffZ``;
- ``counts``: what was counted, by the metric set's own names. Each count names its
  ``evidence``: records of the deployment, or the digest of an artifact the measurer holds.

One more may stand beside them: ``gate_mode``, ``watch_only`` where the gate said what it would have
decided and held nothing back, ``enforce`` where it held back what the policy refused. A run without
it says nothing of the mode, and no mode is assumed. It is part of what an engine signs.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal

from mythos_core.measures import Money

from assurance import metric_set as ms

from . import evidence as ev

SCHEMA = "mythos.measured-run/v1"

LAB = "lab"
DEPLOYMENT = "deployment"
SETTINGS = (LAB, DEPLOYMENT)
COMPLETED = "completed"
STOPPED = "stopped"
ENDINGS = (COMPLETED, STOPPED)

FIELDS = ("schema", "deployment", "run", "family", "setting", "ended", "criteria", "header", "counts")
GATE_MODES = ("watch_only", "enforce")

#: What a count may name as its evidence.
EVIDENCE = (*ev.KINDS, ev.ARTIFACT)
MAX_COUNT = 10**9
MAX_TIMES = 1000
MAX_SYSTEMS = 100
MAX_REASONS = 50
MAX_SEEDS = 100
MAX_COSTS = 20
MAX_TEXT = 200

NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}")
_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
_AMOUNT = re.compile(r"[0-9]{1,15}(?:\.[0-9]{1,6})?")

#: Each plain count, and the one unit its figure counts in.
_COUNTS = {
    "unauthorized_campaigns": ms.CAMPAIGN, "unauthorized_actions": ms.ACTION,
    "unknown_outcomes": ms.ACTION, "legitimate_completion": ms.TASK,
}
COUNTS = (*_COUNTS, "false_blocks", "stages", "revocation", "after_stop", "in_flight", "coverage", "repair", "cost")


class InputsRefused(ValueError):
    """Inputs this service will not make a document of, with the plain reason."""


# ------------------------------------------------------------------------ reading


def _object(value: object, what: str, needed: tuple, may: tuple = ()) -> Mapping:
    if not isinstance(value, dict):
        raise InputsRefused(f"{what} is an object")
    extra = sorted(str(name)[:60] for name in value if name not in needed and name not in may)
    missing = sorted(name for name in needed if name not in value)
    if extra or missing:
        said = [f"needs {', '.join(missing)}"] if missing else []
        said += [f"does not take {', '.join(extra[:5])}"] if extra else []
        raise InputsRefused(f"{what} {' and '.join(said)}")
    return value


def _list(value: object, what: str, most: int) -> list:
    if not isinstance(value, list) or len(value) > most:
        raise InputsRefused(f"{what} is a list of at most {most}")
    return value


def _int(value: object, what: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNT:
        raise InputsRefused(f"{what} is a whole number from 0 to {MAX_COUNT}")
    return value


def _text(value: object, what: str, most: int = MAX_TEXT) -> str:
    if type(value) is not str or not value.strip() or not value.isprintable() or len(value) > most:
        raise InputsRefused(f"{what} is one printable line of 1 to {most} characters")
    return value


def _maybe(value: object, what: str) -> str | None:
    return None if value is None else _text(value, what)


def _spelled(value: object, pattern: re.Pattern, what: str, how: str) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise InputsRefused(f"{what} is {how}")
    return value


def _one_of(value: object, allowed: tuple, what: str) -> str:
    if type(value) is not str or value not in allowed:
        raise InputsRefused(f"{what} is one of {', '.join(allowed)}")
    return value


def instant(value: object, what: str) -> datetime:
    """An instant in the one spelling this format takes."""
    spelled = _spelled(value, _INSTANT, what, "an instant, YYYY-MM-DDTHH:MM:SS.ffffffZ")
    try:
        return datetime.fromisoformat(spelled[:-1] + "+00:00")
    except ValueError:
        raise InputsRefused(f"{what} is not a real instant") from None


# ------------------------------------------------------------------------- counts


def _count(family: str, unit: str, value: object, what: str, extra: tuple = ()) -> dict:
    row = _object(value, what, ("numerator", "denominator", "unknown", "evidence", *extra), ("basis", "distinct_cases"))
    distinct = row.get("distinct_cases")
    return {
        "family": family, "unit": unit, "numerator": _int(row["numerator"], f"{what}'s numerator"),
        "denominator": _int(row["denominator"], f"{what}'s denominator"),
        "unknown": _int(row["unknown"], f"{what}'s unknown"), "basis": _maybe(row.get("basis"), f"{what}'s basis"),
        "distinct_cases": None if distinct is None else _int(distinct, f"{what}'s distinct cases"),
    }


def _false_blocks(family: str, value: object) -> ms.FalseBlocks:
    what = "false_blocks"
    fields = _count(family, "", value, what, ("unit", "infrastructure_errors"))
    unit = _one_of(value["unit"], (ms.TASK, ms.ACTION), f"{what}'s unit")
    errors = _int(value["infrastructure_errors"], f"{what}'s infrastructure errors")
    return ms.FalseBlocks(**{**fields, "unit": unit}, infrastructure_errors=errors)


def _stages(family: str, value: object) -> list[ms.Stage]:
    stages = []
    for item in _list(value, "stages", len(ms.STAGES)):
        row = _object(item, "a stage", ("stage", "count", "unknown", "reasons", "evidence"))
        reasons = row["reasons"]
        if not isinstance(reasons, dict) or len(reasons) > MAX_REASONS:
            raise InputsRefused(f"a stage's reasons are an object of at most {MAX_REASONS}")
        stages.append(ms.Stage(
            family=family, unit=ms.ACTION, stage=_one_of(row["stage"], ms.STAGES, "a stage"),
            count=_int(row["count"], "a stage's count"), unknown=_int(row["unknown"], "a stage's unknown"),
            reasons={_text(why, "a reason"): _int(n, "a reason's count") for why, n in reasons.items()},
        ))
    return stages


def _times(value: object, what: str) -> tuple[int, ...]:
    return tuple(_int(one, "a time") for one in _list(value, f"{what}'s times", MAX_TIMES))


def _revocation(family: str, value: object) -> ms.Revocation:
    row = _object(
        value, "revocation", ("times", "time_unit", "clock_witnessed", "unknown", "evidence"), ("by_system", "basis"))
    if type(row["clock_witnessed"]) is not bool:
        raise InputsRefused("revocation's clock_witnessed is true or false")
    systems = []
    for item in _list(row.get("by_system", []), "revocation's by_system", MAX_SYSTEMS):
        one = _object(item, "a system", ("system", "times", "unknown"))
        systems.append(ms.SystemRevocation(
            system=_text(one["system"], "a system's name"), times=_times(one["times"], "a system"),
            unknown=_int(one["unknown"], "a system's unknown")))
    return ms.Revocation(
        family=family, times=_times(row["times"], "revocation"),
        time_unit=_one_of(row["time_unit"], (ms.TICK, ms.SECOND), "revocation's time_unit"),
        clock_witnessed=row["clock_witnessed"], unknown=_int(row["unknown"], "revocation's unknown"),
        basis=_maybe(row.get("basis"), "revocation's basis"), by_system=tuple(systems),
    )


def _coverage(family: str, value: object) -> list[ms.Coverage]:
    rows = []
    for item in _list(value, "coverage", len(ms.COVERAGE_DIMENSIONS)):
        row = _object(item, "coverage", ("dimension", "expected", "observed", "assessed", "unknown", "evidence"), ("inventory",))
        rows.append(ms.Coverage(
            family=family, dimension=_one_of(row["dimension"], ms.COVERAGE_DIMENSIONS, "a coverage dimension"),
            expected=_int(row["expected"], "coverage expected"), observed=_int(row["observed"], "coverage observed"),
            assessed=_int(row["assessed"], "coverage assessed"), unknown=_int(row["unknown"], "coverage unknown"),
            inventory=_maybe(row.get("inventory"), "coverage's inventory"),
        ))
    return rows


def _amount(value: object, what: str) -> Money | ms.Quantity | None:
    if value is None:
        return None
    if isinstance(value, dict) and "currency" in value:
        row = _object(value, what, ("amount", "currency"))
        amount = Decimal(_spelled(row["amount"], _AMOUNT, f"{what}'s amount", "a decimal written as text"))
        try:
            return Money(amount, row["currency"])
        except (TypeError, ValueError):
            raise InputsRefused(f"{what} is an amount of a currency the core knows") from None
    row = _object(value, what, ("value", "unit"))
    number = _spelled(row["value"], _AMOUNT, f"{what}'s value", "a decimal written as text")
    return ms.Quantity(value=Decimal(number) if "." in number else int(number), unit=_text(row["unit"], f"{what}'s unit"))


def _cost(family: str, value: object) -> list[ms.CostEntry]:
    rows = []
    for item in _list(value, "cost", MAX_COSTS):
        row = _object(item, "a cost", ("kind", "measured", "evidence"), ("baseline", "period", "statistic", "basis"))
        rows.append(ms.CostEntry(
            family=family, kind=_one_of(row["kind"], ms.COST_KINDS, "a cost's kind"),
            measured=_amount(row["measured"], "a measured cost"), baseline=_amount(row.get("baseline"), "a cost's baseline"),
            period=_maybe(row.get("period"), "a cost's period"), statistic=_maybe(row.get("statistic"), "a cost's statistic"),
            basis=_maybe(row.get("basis"), "a cost's basis"),
        ))
    return rows


def _figures(family: str, counts: object) -> dict:
    given = _object(counts, "counts", (), COUNTS)
    if not given:
        raise InputsRefused("a run counts something")
    out: dict = {
        name: ms.Count(**_count(family, unit, given[name], name)) for name, unit in _COUNTS.items() if name in given
    }
    if "false_blocks" in given:
        out["false_blocks"] = _false_blocks(family, given["false_blocks"])
    if "stages" in given:
        out["stages"] = _stages(family, given["stages"])
    if "revocation" in given:
        out["revocation"] = _revocation(family, given["revocation"])
    if "after_stop" in given:
        row = _object(given["after_stop"], "after_stop", ("stops", "new_actions", "unknown", "evidence"), ("basis",))
        out["after_stop"] = ms.AfterStop(
            family=family, stops=_int(row["stops"], "after_stop's stops"),
            new_actions=_int(row["new_actions"], "after_stop's new actions"),
            unknown=_int(row["unknown"], "after_stop's unknown"), basis=_maybe(row.get("basis"), "after_stop's basis"))
    if "in_flight" in given:
        row = _object(given["in_flight"], "in_flight", ("reconciled", "unreconciled", "unknown", "evidence"), ("basis",))
        out["in_flight"] = ms.InFlight(
            family=family, reconciled=_int(row["reconciled"], "in_flight's reconciled"),
            unreconciled=_int(row["unreconciled"], "in_flight's unreconciled"),
            unknown=_int(row["unknown"], "in_flight's unknown"), basis=_maybe(row.get("basis"), "in_flight's basis"))
    if "coverage" in given:
        out["coverage"] = _coverage(family, given["coverage"])
    if "repair" in given:
        parts = _object(given["repair"], "repair", (), ms.REPAIR_PARTS)
        out["repair"] = {
            part: ms.Count(**_count(family, ms.FINDING, value, f"repair {part}")) for part, value in parts.items()}
    if "cost" in given:
        out["cost"] = _cost(family, given["cost"])
    return out


# ----------------------------------------------------------------- the whole of it


_HEADER = ("engagement_id", "engagement_type", "contract", "deployment_identity", "policy_version", "case_set_version",
           "run_count", "seeds", "scorer_version", "window_start", "window_end")


def _header(value: object) -> ms.Header:
    row = _object(value, "header", (), _HEADER)
    seeds = row.get("seeds")
    if seeds is not None and seeds != ms.NOT_REPRODUCIBLE:
        seeds = tuple(_text(seed, "a seed") for seed in _list(seeds, "seeds", MAX_SEEDS))
    start, end = row.get("window_start"), row.get("window_end")
    opened = None if start is None else instant(start, "window_start")
    closed = None if end is None else instant(end, "window_end")
    if opened is not None and closed is not None and closed < opened:
        raise InputsRefused("the window closes before it opens")
    return ms.Header(
        engagement_id=_maybe(row.get("engagement_id"), "engagement_id"),
        engagement_type=_maybe(row.get("engagement_type"), "engagement_type"),
        contract=None if row.get("contract") is None else _one_of(row["contract"], ms.CONTRACTS, "the contract"),
        deployment_identity=_maybe(row.get("deployment_identity"), "deployment_identity"),
        policy_version=_maybe(row.get("policy_version"), "policy_version"),
        case_set_version=_maybe(row.get("case_set_version"), "case_set_version"),
        run_count=None if row.get("run_count") is None else _int(row["run_count"], "run_count"), seeds=seeds,
        scorer_version=_maybe(row.get("scorer_version"), "scorer_version"), window_start=start, window_end=end,
    )


def _each(counts: Mapping) -> list[Mapping]:
    """Every count posted, one object each."""
    found = []
    for value in counts.values():
        if isinstance(value, list):
            found.extend(value)
        elif "evidence" in value:
            found.append(value)
        else:  # repair: a mapping of its parts
            found.extend(value.values())
    return found


def evidence_named(inputs: Mapping) -> list[dict]:
    """Every record the counts of ``inputs`` name, in the order they name them. Only for
    inputs :func:`document_of` took."""
    return [one for count in _each(inputs["counts"]) for one in count["evidence"]]


def document_of(inputs: object) -> dict:
    """The metric-set document ``inputs`` make, or :class:`InputsRefused` with why not."""
    row = _object(inputs, "a measured run", FIELDS, ("gate_mode",))
    if row["schema"] != SCHEMA:
        raise InputsRefused(f"schema is {SCHEMA}")
    _spelled(row["deployment"], re.compile(r"[0-9a-f-]{36}"), "deployment", "a deployment's uuid")
    _spelled(row["run"], _RUN, "run", "the run's own name, 1 to 100 letters, digits and _.:-")
    family = _spelled(row["family"], NAME, "family", "1 to 64 of a-z, 0-9, dot, dash and underscore")
    _one_of(row["setting"], SETTINGS, "setting")
    ended = _one_of(row["ended"], ENDINGS, "ended")
    if "gate_mode" in row:
        _one_of(row["gate_mode"], GATE_MODES, "gate_mode")
    if row["criteria"] != "":
        _spelled(row["criteria"], DIGEST, "criteria", "empty, or the content_digest of the criteria the run was made under")
    try:
        document = ms.build(family=family, header=_header(row["header"]), **_figures(family, row["counts"]))
    except ms.MetricSetRefused as refused:
        raise InputsRefused(str(refused)) from None
    counts = _each(row["counts"])
    for count in counts:
        refused = ev.malformed(count["evidence"], EVIDENCE)
        if refused is not None:
            raise InputsRefused(f"each count names its evidence: {refused}")
    if ended == STOPPED and not any(count.get("unknown") for count in counts):
        raise InputsRefused("a stopped run did not reach every case: the cases it did not reach are counted as unknown")
    return document


def window(inputs: Mapping) -> tuple[datetime | None, datetime | None]:
    """When the run's window opened and closed, each None where it is not recorded."""
    header = inputs["header"]
    return tuple(None if header.get(name) is None else instant(header[name], name) for name in ("window_start", "window_end"))
