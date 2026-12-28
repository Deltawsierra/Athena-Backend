"""Every forecast is kept before its period begins, and held later against what happened.

:func:`fix_forecast` takes the result in force of a scenario and keeps it as the forecast of one
future quarter or year: the version, the run, its digest, and the figures a check needs. A
period that has begun is refused. A forecast is never changed; a later one that shares days with
it stands beside it, and the first one counts, whatever came of either.

:func:`checks` holds each forecast against the ledger's confirmed and final losses of its
scenario (every version of it) and its period. It says "not yet", with what is missing, until
the period is over, no entry of it is open or unconfirmed, and two people have said that the
ledger is complete for it. It asks that of a period with losses too: else a bad year would count
at once and a quiet one would wait, and the count would lean to the bad ones. It says "cannot be
said" where a cost is unknown or in another currency than the forecast. A cost stands before
anything came back, as the forecast's line does before insurance.

Over all finished periods it counts how many real ones passed each mark against how many should
have, with the exact binomial interval, and gives a proper score beside a simple comparison
(:mod:`.engine.forecast_check`). Under :data:`ENOUGH` finished periods it says that these are too
few and gives neither.

Made-up periods hold what somebody made up and never read the ledger. They are kept in the same
tables, counted apart, and named (:data:`MADE_UP_SAYS`) wherever they appear.

A check is made when it is asked for and is not stored. It changes no forecast and no figure of
a scenario. No release, claim or stop reads this module.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC
from decimal import Decimal
from functools import cached_property

from django.utils import timezone

from . import losses, tail_service
from .engine import forecast_check as arithmetic
from .engine.money import decimal_text
from .engine.stated import MADE_UP, REAL, ends
from .engine.taxonomy import FAMILIES, LossFamily
from .models import (
    LossForecast,
    PeriodConfirmation,
    PeriodStatement,
    SimulationResult,
    _read_stated,
    _stated_refused,
    engine_stated,
)
from .tolerance import _between, _percent, whole_scenario

SCHEMA = "mythos.economics.loss-forecast/v1"
LINE = "gross_cash"
#: With fewer finished periods than this nothing is said over all of them.
ENOUGH = 20
#: With fewer earlier real periods than this there is no comparison forecast.
EARLIER = 3
LISTED = 100
TIME_BUDGET_SECONDS = 120.0
NOT_YET, CHECKED, CANNOT_BE_SAID = "not yet", "checked", "cannot be said"
MADE_UP_SAYS = "made up: this checks the arithmetic, not the world"
TOO_FEW = "too few to say anything about accuracy"
NONE_YET = "none yet: no forecast of this scenario has been fixed for a period before it began"
COUNTS = (
    "A period stands above a mark where it cost more than its forecast's mark. How many should have is added up "
    "from each forecast's own simulated periods, because a mark at nought is passed by any loss."
)
METHOD = (
    "Exact binomial interval (Clopper and Pearson) at 0.95; it takes the periods as independent of each other. A cost "
    "known only as a range counts as a least and a most."
)
SCORE_MEANS = (
    "The quantile score is the average distance, in money, between a forecast's marks and what really happened, where "
    "a loss above a high mark weighs most: nought is the best there is, and lower is better."
)
COMPARISON_IS = (
    f"The comparison is one number, what the periods of the same scenario and length that ended before this one began "
    f"cost on average, used at every mark, and only where there are at least {EARLIER} of them."
)
CHANGES_NOTHING = (
    "A check changes no forecast and no figure of a scenario, and no release, no claim and no stop reads it."
)
_STEP = Decimal("0.000001")


def _share(part, whole) -> str:
    return decimal_text((Decimal(part) / Decimal(whole)).quantize(_STEP))


# ------------------------------------------------------------ fixing a forecast


def fix_forecast(deployment, scenario, said: dict, author, *, time_budget: float = TIME_BUDGET_SECONDS) -> LossForecast:
    """Keep the result in force of ``scenario`` as the forecast of the period ``said`` names.
    For a quarter the run is drawn once more, so its caller holds a run slot."""
    from . import report

    said = _read_stated(engine_stated.forecast_period, said)
    today = timezone.now().astimezone(UTC).date().isoformat()
    if said["origin"] == REAL and said["period"]["from"] <= today:
        raise _stated_refused("forecast_period_has_begun", f"it begins on {said['period']['from']}")
    standing = losses.in_force_on(scenario.pk, today)
    if standing["simulation"] is None:
        raise _stated_refused("forecast_none_in_force", standing["why"])
    run = SimulationResult.objects.select_related("scenario").get(deployment=deployment, uuid=standing["simulation"])
    if report.stored_row_failures(run, None, None, run.scenario, None):
        raise _stated_refused("stated_not_verified", "the result in force")
    row = LossForecast(
        deployment=deployment, scenario=run.scenario, simulation=run, said=said, author=author,
        figures=_figures(run, said["period"]["length"], time_budget),
    )
    row.save()
    return row


def _figures(run: SimulationResult, length: str, time_budget: float) -> dict:
    record = run.record
    if record.get("basis") != "annual_loss":
        raise _stated_refused("forecast_without_spread", "it counts the loss of one incident and not of a year")
    expected = record["scenario"][LINE]["mean"]
    if length == "year":
        made = tail_service.issue_reading(run, time_budget=time_budget)
        reading, why = tail_service.reading_of(run)
        if reading is None:
            raise _stated_refused("forecast_without_spread", made.detail or why)
        spread, events = reading["lines"][LINE]["years"], Decimal(record["occurrences"]["total"]) / run.draws
        of = "the run's simulated years"
    else:
        held = _quarter(run, time_budget)
        spread, events = held["spread"], Decimal(held["events"])
        expected = None if expected is None else held["mean"]
        of = "the first quarter of each of the run's simulated years; no season is known and none is assumed"
    none = sum(at - above for loss, above, at in spread if Decimal(loss) == 0)
    own = record.get("occurrence")
    return {
        "schema": SCHEMA,
        "result": str(run.uuid),
        "result_digest": run.result_digest,
        "input_digest": run.input_digest,
        "seed": run.seed,
        "simulated_periods": run.draws,
        "currency": record["reporting_currency"],
        "line": LINE,
        # None where the stated figures have no finite mean.
        "expected_loss": expected,
        "expected_events": decimal_text(events.quantize(_STEP)),
        "chance_of_no_loss": _share(none, run.draws),
        "frequency": record["frequency"] if own is None
        else {"times_a_year": {event["event_key"]: event["times_a_year"] for event in own["events"]}},
        "kinds": sorted({one["family"] for event in record["events"] for one in event["components"]}),
        "complete": record["scenario"]["complete"] is True,
        "spread_of": of,
        "spread": spread,
    }


def _quarter(run: SimulationResult, time_budget: float) -> dict:
    from . import simulation_service
    from .engine import quarter, scenario_simulation

    clock = time.monotonic()

    def check_time(stage: str) -> None:
        if time.monotonic() - clock > time_budget:
            raise scenario_simulation.ScenarioSimulationRefused("time_over_budget", f"past {time_budget:g} s at {stage}")

    try:
        return quarter.spread(
            simulation_service.load_input_of(run), seed=int(run.seed), draws=run.draws,
            severe_percentile=Decimal(run.severe_percentile), input_digest=run.input_digest,
            outcomes_sha256=run.record["outcomes_sha256"], check_time=check_time,
        )
    except Exception as error:  # nothing is fixed, and the answer says why
        raise _stated_refused(
            "forecast_without_spread", f"a quarter of it could not be drawn: {getattr(error, 'code', type(error).__name__)}"
        ) from error


# ------------------------------------------------------------ holding one against the ledger


@dataclass
class _Check:
    """One forecast and what came of it."""

    row: LossForecast
    root: int
    state: str = NOT_YET
    missing: list[str] = field(default_factory=list)
    #: Why this one is not counted over all periods, whatever happened.
    apart: str | None = None
    events: int | None = None
    near_misses: int = 0
    least: Decimal | None = None
    most: Decimal | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def origin(self) -> str:
        return self.row.said["origin"]

    @property
    def period(self) -> dict:
        return self.row.said["period"]

    @property
    def figures(self) -> dict:
        return self.row.figures

    @property
    def counted(self) -> bool:
        return self.state == CHECKED and self.apart is None

    @cached_property
    def marks(self) -> list[tuple[Decimal, Decimal, int]]:
        """Each mark: its level, its amount, and how many simulated periods passed it."""
        n = self.figures["simulated_periods"]
        return [(level, *arithmetic.mark(self.figures["spread"], n, level)) for level in arithmetic.LEVELS]

    def passed(self, amount: Decimal) -> int:
        """How many of the marks ``amount`` stands above."""
        return sum(amount > mark for _, mark, _ in self.marks)

    def score(self, stated: Decimal | None = None) -> tuple[Decimal, Decimal]:
        """This forecast's score, or that of ``stated`` used at every mark."""
        marks = [(level, mark if stated is None else stated) for level, mark, _ in self.marks]
        return arithmetic.quantile_score(marks, self.least, self.most)


@dataclass
class _Ledger:
    """What was recorded of a deployment, read once for all of its forecasts."""

    deployment: object

    def __post_init__(self):
        self.entries, _, self.stands = losses.walk(self.deployment)
        self.statements = list(
            PeriodStatement.objects.filter(deployment=self.deployment).select_related("forecast").order_by("id"))
        self.confirmed = {
            row.statement_id: row for row in PeriodConfirmation.objects.filter(deployment=self.deployment)}
        self.versions: dict[int, frozenset[int]] = {}

    def scenario(self, scenario_id: int) -> frozenset[int]:
        if scenario_id not in self.versions:
            every = frozenset(whole_scenario(scenario_id))
            self.versions.update(dict.fromkeys(every, every))
        return self.versions[scenario_id]

    def word(self, check: _Check) -> tuple[PeriodStatement | None, PeriodConfirmation | None]:
        """The confirmed statement of the check's period, or one that waits, or none."""
        waits = None
        for row in self.statements:
            of = row.forecast
            if of.scenario_id not in self.scenario(check.row.scenario_id) or of.said != check.row.said:
                continue
            second = self.confirmed.get(row.pk)
            if not row.holds() or (second is not None and not second.holds()):
                continue
            if second is not None:
                return row, second
            waits = row
        return waits, None


def _read_ledger(check: _Check, held: _Ledger, second: PeriodConfirmation | None) -> None:
    """What the ledger holds of the check's scenario and period."""
    versions, period, code = held.scenario(check.row.scenario_id), check.period, check.figures["currency"]
    waiting: Counter = Counter()
    unsaid: Counter = Counter()
    other_kinds: set[str] = set()
    events = near = nameless = later = 0
    low = high = Decimal(0)

    def within(row) -> bool:
        return period["from"] <= row.said["happened_on"] <= period["to"]

    def touches(row) -> bool:
        """Whether an entry that does not count yet, or one it corrects, is of this period."""
        while row is not None:
            if row.scenario_id in versions and (not row.holds() or within(row)):
                return True
            row = held.entries.get(row.corrects_id)
        return False

    for row, why in held.stands:
        if why in (losses.NOT_VERIFIED, losses.NOT_CONFIRMED):
            waiting[why] += touches(row)
            continue
        if not within(row):
            continue
        if row.scenario_id not in versions:
            nameless += row.scenario_id is None
            continue
        if why == losses.STILL_OPEN:
            waiting[why] += 1
            continue
        later += second is not None and row.recorded_at > second.recorded_at
        if row.said["near_miss"]:
            near += 1
            continue
        events += 1
        if row.said["kind"] not in check.figures["kinds"]:
            other_kinds.add(FAMILIES[LossFamily(row.said["kind"])].label)
        if why == losses.COST_UNKNOWN:
            unsaid["its cost is not known, and an unknown is not a nought"] += 1
        elif any(cost["currency"] != code for cost in row.said["costs"]):
            unsaid[f"its cost is not in {code}, and no rate is looked up"] += 1
        else:
            for cost in row.said["costs"]:
                least, most = ends(cost)
                low, high = low + least, high + most
    check.missing += [f"{_entries(n)}: {why}" for why, n in sorted(waiting.items()) if n]
    if nameless:
        check.notes.append(f"{_entries(nameless)}: of this period, but naming no scenario, so counted for none")
    if later:
        check.notes.append(f"{_entries(later)}: recorded after the period was stated complete, and counted")
    if other_kinds:
        check.notes.append(f"the forecast held no loss of this kind: {', '.join(sorted(other_kinds))}")
    if check.missing:
        return
    check.events, check.near_misses = events, near
    if unsaid:
        check.state = CANNOT_BE_SAID
        check.missing = [f"{_entries(n)}: {why}" for why, n in sorted(unsaid.items())]
        return
    check.state, check.least, check.most = CHECKED, low, high


def _entries(n: int) -> str:
    return f"{n} entry" if n == 1 else f"{n} entries"


def _hold(check: _Check, held: _Ledger, today: str) -> None:
    if check.origin == REAL and today <= check.period["to"]:
        check.missing.append(f"the period is not over: its last day is {check.period['to']}")
        return
    word, second = held.word(check)
    if word is None:
        check.missing.append(
            "nobody has stated that the period is complete, and no entry is not the same as no loss"
            if check.origin == REAL else "nobody has stated what is made up of this period")
    elif second is None:
        check.missing.append("the statement about the period waits for a second person")
    if check.origin == REAL:
        _read_ledger(check, held, second)
    elif second is not None:
        check.state, check.events = CHECKED, word.said["events"]
        check.least, check.most = ends(word.said["cost"])


def _checked(deployment, scenario_id=None) -> tuple[list[_Check], list[LossForecast]]:
    """Every forecast that verifies, in the order they were fixed, with what came of it; and
    those that do not verify."""
    held = _Ledger(deployment)
    today = timezone.now().astimezone(UTC).date().isoformat()
    rows = LossForecast.objects.filter(deployment=deployment).order_by("id")
    if scenario_id is not None:
        rows = rows.filter(scenario_id__in=held.scenario(scenario_id))
    found, broken = [], []
    taken: dict[tuple, list[dict]] = {}
    for row in rows:
        root = min(held.scenario(row.scenario_id))
        if not row.holds():
            broken.append((root, row))
            continue
        check = _Check(row, root)
        before = taken.setdefault((root, check.origin), [])
        if any(root == other for other, _ in broken):
            check.apart = "an earlier forecast of this scenario does not verify, so which came first cannot be said"
        elif any(p["from"] <= check.period["to"] and check.period["from"] <= p["to"] for p in before):
            check.apart = "an earlier forecast holds days of this period: the first one counts, and this stands beside it"
        else:
            before.append(check.period)
            if not check.figures["complete"]:
                check.apart = "a part of the loss was unknown when it was fixed, so its marks are not of the whole loss"
        _hold(check, held, today)
        found.append(check)
    return found, [row for _, row in broken]


# ------------------------------------------------------------ over all finished periods


def _over_all(checks: list[_Check]) -> dict:
    """How the counted, finished periods fell, or that they are too few."""
    done = [check for check in checks if check.counted]
    n = len(done)
    if n < ENOUGH:
        return {
            "finished_periods": n, "at_least": ENOUGH, "marks": None, "score": None,
            "statement": f"{TOO_FEW}: {n} finished {'period' if n == 1 else 'periods'}, and {ENOUGH} are the least",
        }
    marks = []
    for at, level in enumerate(arithmetic.LEVELS):
        should = sum((Decimal(c.marks[at][2]) / c.figures["simulated_periods"] for c in done), Decimal(0))
        least = sum(c.least > c.marks[at][1] for c in done)
        most = sum(c.most > c.marks[at][1] for c in done)
        low, high = arithmetic.exact_interval(least, n)[0], arithmetic.exact_interval(most, n)[1]
        name = f"{decimal_text(level * 100)} percent"
        inside = low <= should / n <= high
        marks.append({
            "mark": name, "should_have": decimal_text(should.quantize(Decimal("0.01"))), "fell_above": [least, most],
            "of": n, "share_that_should_have": _share(should, n),
            "interval": [decimal_text(edge.quantize(_STEP)) for edge in (low, high)], "inside_the_interval": inside,
            "sentence": f"Above the {name} mark: {_between([str(least), str(most)])} of {n}, where "
            f"{decimal_text(should.quantize(Decimal('0.1')))} should have been. " + (
                "The interval holds both: these periods cannot tell them apart." if inside else
                "That is further off than the interval allows: too many large losses." if low > should / n else
                "That is further off than the interval allows: too few large losses."),
        })
    return {
        "finished_periods": n, "at_least": ENOUGH, "statement": None, "counts": COUNTS, "method": METHOD, "marks": marks,
        "score": {"means": SCORE_MEANS, "comparison_is": COMPARISON_IS, "by_currency": _scores(done)},
    }


def _scores(done: list[_Check]) -> list[dict]:
    served = []
    for code in sorted({check.figures["currency"] for check in done}):
        mine, shown = [check for check in done if check.figures["currency"] == code], _shown(code)

        def average(scores: list[tuple[Decimal, Decimal]], shown=shown) -> dict:
            least, most = (sum(ends) / len(scores) for ends in zip(*scores, strict=True))
            return {"least": shown(decimal_text(least)), "most": shown(decimal_text(most)), "exact": least == most}

        beside = []
        for check in mine:
            earlier = [(one.least + one.most) / 2 for one in mine if one.root == check.root
                       and one.period["length"] == check.period["length"] and one.period["to"] < check.period["from"]]
            if len(earlier) >= EARLIER:
                beside.append((check.score(), check.score(sum(earlier) / len(earlier))))
        served.append({
            "currency": code, "periods": len(mine), "score": average([check.score() for check in mine]),
            "comparison": {
                "periods": len(beside), "forecast": average([own for own, _ in beside]),
                "average_of_earlier_periods": average([simple for _, simple in beside]),
            } if beside else {"not_reported": f"no period had {EARLIER} finished ones before it"},
        })
    return served


# ------------------------------------------------------------ what is served


def _shown(code: str):
    from .report import _Shown

    return _Shown(code)


_PARTS = ("at or below the 50 percent mark", "between the 50 and the 80 percent mark",
          "between the 80 and the 90 percent mark", "between the 90 and the 95 percent mark",
          "above the 95 percent mark")


def _outcome(check: _Check, shown) -> dict:
    served = {"state": check.state, "missing": check.missing, "notes": check.notes, "events": check.events,
              "near_misses": check.near_misses, "cost": None, "simulated_periods_that_cost_more": None, "part": None,
              "sentence": f"{check.state.capitalize()}: {'; '.join(check.missing)}."}
    if check.state != CHECKED:
        return served
    n, length = check.figures["simulated_periods"], check.period["length"]
    beyond = [arithmetic.beyond(check.figures["spread"], n, end) for end in (check.most, check.least)]
    shares = [_share(beyond[0][0], n), _share(beyond[1][1], n)]
    parts = [_PARTS[check.passed(end)] for end in (check.least, check.most)]
    part = "no loss" if check.most == 0 else _between(parts, " or up to ")
    amounts = [shown(end) for end in (check.least, check.most)]
    happened = "1 event" if check.events == 1 else f"{check.events} events"
    return {
        **served, "cost": {"least": amounts[0], "most": amounts[1], "exact": check.least == check.most},
        "simulated_periods_that_cost_more": shares, "part": part,
        "sentence": f"{happened} against {check.figures['expected_events']} expected. The {length} cost {shown.code} "
        f"{_between(amounts)}: {part}; {_between([_percent(Decimal(s)) for s in shares])} of the simulated {length}s "
        "cost more.",
    }


def served(row: LossForecast, check: _Check | None = None) -> dict:
    """One forecast as it was fixed and, where a check is given, what came of it."""
    figures, shown = row.figures, _shown(row.figures["currency"])
    document = {
        "uuid": str(row.uuid), "origin": row.said["origin"], "period": row.said["period"],
        "scenario": str(row.scenario.uuid), "title": row.scenario.title,
        "fixed_by": row.author_username, "fixed_at": row.recorded_at.isoformat(), "digest": row.content_digest,
        "forecast": {
            **{key: figures[key] for key in (
                "result", "result_digest", "currency", "expected_events", "chance_of_no_loss", "frequency", "kinds",
                "complete", "simulated_periods", "spread_of")},
            "measure": "before insurance",
            "expected_loss": shown(figures["expected_loss"]),
            "marks": [{"mark": f"{decimal_text(level * 100)} percent", "amount": shown(amount),
                       "simulated_periods_above": _share(above, figures["simulated_periods"])}
                      for level, amount, above in _Check(row, 0).marks],
        },
    }
    if row.said["origin"] == MADE_UP:
        document["statement"] = MADE_UP_SAYS
    if check is not None:
        document |= {"counts": check.apart is None, "why_not": check.apart, "check": _outcome(check, shown)}
    return document


def checks(deployment) -> dict:
    """Every forecast of the deployment held against what happened, the made-up ones apart."""
    found, broken = _checked(deployment)
    answer = {"deployment": str(deployment.uuid), "statement": CHANGES_NOTHING,
              "not_verified": [str(row.uuid) for row in broken]}
    for origin in (REAL, MADE_UP):
        mine = [check for check in found if check.origin == origin]
        answer[origin] = {
            **({"statement": MADE_UP_SAYS} if origin == MADE_UP else {}),
            "over_all_periods": _over_all(mine),
            "forecasts": [served(check.row, check) for check in mine[::-1][:LISTED]],
            "not_listed": max(0, len(mine) - LISTED),
        }
    return answer


def fared(result: SimulationResult) -> dict:
    """The report's short part: how earlier forecasts of the result's scenario fared."""
    found, broken = _checked(result.deployment, result.scenario_id)
    answer = {"none": None if found or broken else NONE_YET, "statement": CHANGES_NOTHING, "not_verified": len(broken)}
    for origin in (REAL, MADE_UP):
        mine = [check for check in found if check.origin == origin]
        ended = [check for check in mine if check.state != NOT_YET]
        answer[origin] = None if not mine else {
            **({"statement": MADE_UP_SAYS} if origin == MADE_UP else {}),
            "fixed": len(mine), "checked": sum(check.state == CHECKED for check in mine),
            "not_yet": len(mine) - len(ended), "over_all_periods": _over_all(mine),
            "latest": [{
                "period": check.period, "counts": check.apart is None,
                "sentence": _outcome(check, _shown(check.figures["currency"]))["sentence"],
            } for check in sorted(ended, key=lambda check: check.period["to"])[::-1][:3]],
        }
    return answer


__all__ = [
    "CANNOT_BE_SAID", "CHECKED", "ENOUGH", "MADE_UP_SAYS", "NONE_YET", "NOT_YET", "TOO_FEW", "checks", "fared",
    "fix_forecast", "served",
]
