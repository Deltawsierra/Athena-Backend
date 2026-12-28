"""What changed since last time: two stored runs of one scenario, and what moved them (spec section 50).

:func:`compared` takes the newest completed run of a scenario and the one before it (or the two
the caller names, or the newest one on record on a day), says how the average year, the bad year
and the chance of passing the accepted line moved, and gives each cause its share
(:mod:`.engine.what_changed`). It records nothing and changes no figure: both runs stay as they are.

- **The change** is the difference between the two runs' own figures, as their reports show them.
- **The engine stands first.** Where the older run was made by another version of the engine, its
  inputs are run again by today's, with its own seed and years: what that moves is the engine's.
- **The shares** are drawn with the newer run's seed on both sides. **The rest** is what is left:
  the chance in the draw where the two runs did not draw the same years, and the rounding.
- **Refused, never guessed:** a run whose stored rows do not verify, or whose inputs can no
  longer be read from its rows as they were; two currencies; a run of one incident and not of a year.
- What a study says and what a person stated are the runs' own inputs, shown as recorded; a figure
  its licence keeps back stays back.

Nothing here is on a stop path. It draws, so its routes take a run slot (:mod:`.capacity`) and
answer under one deadline; above :data:`MOST_YEARS` simulated years in all it draws fewer and says so.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from datetime import time as clock
from decimal import ROUND_HALF_EVEN, Decimal
from fractions import Fraction

from django.urls import reverse

from assurance.models import Finding

from . import report, simulation_service, tolerance
from .engine.currency import minor_units
from .engine.money import decimal_text
from .models import (
    SIMULATION_COMPLETED,
    CausalEffect,
    EffectFinding,
    FinancialScenario,
    RemediationOption,
    RepairList,
    SimulationResult,
)
from .typed_text import without_credentials

SCHEMA = "mythos.economics.what-changed/v1"
BY_CAUSE, BY_CHANGE = "cause", "change"
#: The most simulated years drawn for the shares, over every combination together.
MOST_YEARS = 26_000_000
FEWEST_DRAWS = 10_000
#: The most changes that are given a share each.
MOST_CHANGES = 60
NO_DIFFERENCE = "no difference that can be told"
MOVES_NOTHING = "moves nothing"
NAMES = {
    "average_year": "The average year",
    "bad_year": "The bad year",
    "chance_over_the_line": "The chance of passing the accepted line",
}
_KEYS = {"average_year": "expected_annual_loss", "bad_year": "severe_plausible"}
#: The versions that decide which years are drawn: another one draws other years.
_DRAWS = frozenset(
    {"sampler", "bit_generator", "substream_domain", "stream_domain", "numpy"}
)
_STEP = Decimal("0.000001")
REFUSALS: Mapping[str, str] = {
    "changes_no_earlier_run": "there is no earlier completed run of this scenario to compare with",
    "changes_run_unknown": "a run named is not a completed run of this scenario",
    "changes_run_not_verified": "a run's stored rows do not verify, so its figures are not read",
    "changes_inputs_not_reproduced": "a run's rows no longer give the inputs it was made on",
    "changes_currency_differs": "the two runs are in two currencies: none is converted here",
    "changes_not_a_year": "a run says nothing of how often its events come: it has no average year",
    "changes_too_many": "more changes than one request works out one by one: ask by cause",
    "changes_order_wrong": "the run compared with is not older than the other",
}
LIMITS = (
    "A share says what the arithmetic gives when the old input is replaced by the new one. It is not a finding of "
    "why somebody changed it.",
    "Which input stands under which cause follows a fixed rule, stated in the documentation of this report.",
    "Two causes that work on the same loss share their joint effect evenly.",
)


class ChangesRefused(ValueError):
    """Two runs that are not compared. ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = (
            code,
            f"{REFUSALS[code]}{f' ({detail})' if detail else ''}",
        )
        super().__init__(f"{code}: {self.detail}")


def _engine():
    from .engine import scenario_simulation as ss
    from .engine import what_changed as wc

    return ss, wc


# --------------------------------------------------------------------- which two runs


def pair(
    scenario: FinancialScenario, *, newer=None, older=None, since: date | None = None
) -> tuple[SimulationResult, SimulationResult]:
    """``(older, newer)``: by default the newest completed run of any version of the scenario and
    the one before it; the ones named; or the last one on record at the end of ``since`` (UTC)."""
    runs = (
        SimulationResult.objects.exposure_runs()
        .filter(
            deployment=scenario.deployment_id,
            scenario__in=tolerance.whole_scenario(scenario.pk),
            status=SIMULATION_COMPLETED,
        )
        .select_related("scenario")
        .order_by("-id")
    )

    def named(wanted) -> SimulationResult:
        found = runs.filter(uuid=wanted).first()
        if found is None:
            raise ChangesRefused("changes_run_unknown", str(wanted))
        return found

    last = named(newer) if newer is not None else runs.first()
    if last is None:
        raise ChangesRefused("changes_no_earlier_run")
    if older is not None:
        first = named(older)
        if first.pk >= last.pk:
            raise ChangesRefused("changes_order_wrong")
        return first, last
    before = runs.filter(pk__lt=last.pk)
    if since is not None:
        before = before.filter(
            recorded_at__lt=datetime.combine(
                since + timedelta(days=1), clock.min, tzinfo=UTC
            )
        )
    first = before.first()
    if first is None:
        raise ChangesRefused(
            "changes_no_earlier_run", "" if since is None else f"on {since.isoformat()}"
        )
    return first, last


class _Run:
    """One stored run: its report, its inputs read again from its rows, and its own years."""

    def __init__(self, result: SimulationResult):
        ss, _ = _engine()
        self.result, self.built = result, report.build_report(result)
        if not (
            report.verifies(self.built) and self.built["integrity"]["verified"] is True
        ):
            raise ChangesRefused("changes_run_not_verified", str(result.uuid))
        if self.built["simulation"]["basis"] != "annual_loss":
            raise ChangesRefused("changes_not_a_year", str(result.uuid))
        self.code = self.built["currency"]["code"]
        self.si = simulation_service.load_input_of(result)
        now = ss.canonical_inputs(
            self.si, severe_percentile=Decimal(result.severe_percentile)
        )
        self.other_versions = _differ(result.inputs["versions"], now["versions"])
        apart = {"versions", "rules"}
        if {k: v for k, v in now.items() if k not in apart} != {
            k: v for k, v in result.inputs.items() if k not in apart
        }:
            raise ChangesRefused("changes_inputs_not_reproduced", str(result.uuid))
        self.lines = self.built["summary"]["lines"]
        self.line = (
            "retained_cash" if "p50" in self.lines["retained_cash"] else "gross_cash"
        )

    def figure(self, name: str) -> tuple[Decimal | None, str | None]:
        block, key = self.lines[self.line], _KEYS[name]
        value = block.get(key)
        if value is None:
            return None, (block.get("not_reported") or {}).get(
                key, "not reported"
            ) if isinstance(block.get("not_reported"), Mapping) else str(
                block.get("not_reported")
            )
        return Decimal(value), None

    def served(self) -> dict:
        simulation, result = self.built["simulation"], self.result
        return {
            "run": simulation["uuid"],
            "recorded_at": simulation["recorded_at"],
            "scenario": str(result.scenario.uuid),
            "title": result.scenario.title,
            "seed": simulation["seed"],
            "years": simulation["draws"],
            "input_digest": simulation["input_digest"],
            "result_digest": simulation["result_digest"],
            "grade": self.built["grade"],
            "banner": self.built["banner"],
            "complete": self.built["summary"]["complete"],
        }


def _differ(held: Mapping, other: Mapping) -> dict:
    """The versions both name and in which they differ; formulas are an input of their own."""
    return {
        key: held[key]
        for key in sorted(set(held) & set(other) - {"formulas", "schema"})
        if held[key] != other[key]
    }


def _known(
    older: FinancialScenario, newer: FinancialScenario, wc
) -> tuple[object, dict[str, list[str]]]:
    """What the records say of the findings behind the events, and each event's findings by title."""

    def linked(scenario) -> dict[str, set[str]]:
        held: dict[str, set[str]] = {}
        rows = EffectFinding.objects.filter(effect__scenario=scenario).values_list(
            "finding", "effect__loss_event__event_key"
        )
        for finding, event in rows:
            held.setdefault(str(finding), set()).add(event)
        return held

    before, now = linked(older), linked(newer)
    came, went = set(now) - set(before), set(before) - set(now)
    rows = {
        str(f.uuid): f
        for f in Finding.objects.filter(
            deployment=newer.deployment_id, uuid__in=came | went
        )
    }
    closed = {f for f in went if f in rows and rows[f].status == Finding.Status.CLOSED}
    titles: dict[str, list[str]] = {}
    for finding in sorted(came | closed):
        if finding in rows:
            for event in sorted((now if finding in came else before)[finding]):
                titles.setdefault(event, []).append(rows[finding].title)
    event_of = {}
    for effect in CausalEffect.objects.filter(
        scenario__in=(older.pk, newer.pk)
    ).select_related("loss_event"):
        event_of[effect.effect_key] = effect.loss_event.event_key
    return wc.Known(
        new_findings=frozenset(event for f in came for event in now[f]),
        closed_findings=frozenset(event for f in closed for event in before[f]),
        event_of=event_of,
        less_often=older.pk != newer.pk and _rarer_shown(older, newer),
    ), titles


def _rarer_shown(older: FinancialScenario, newer: FinancialScenario) -> bool:
    """Whether a retest showed that a control held which makes the scenario rarer, recorded as an
    option of a version from the older one up to, and not with, the newer."""
    from . import remediation_service

    versions = [
        pk for pk in tolerance.whole_scenario(older.pk) if older.pk <= pk < newer.pk
    ]
    for option in RemediationOption.objects.filter(
        scenario__in=versions
    ).select_related("scenario"):
        parsed = option.option()
        if (
            parsed.frequency_reduction is not None
            and parsed.observed_by is not None
            and remediation_service.control_held(option.scenario, parsed.observed_by)[0]
        ):
            return True
    return False


# --------------------------------------------------------------------- the comparison


class _Comparison:
    def __init__(
        self,
        older: SimulationResult,
        newer: SimulationResult,
        *,
        by: str,
        time_budget: float,
    ):
        self.ss, self.wc = _engine()
        deadline = time.monotonic() + time_budget

        def check_time(stage: str) -> None:
            if time.monotonic() > deadline:
                raise self.ss.ScenarioSimulationRefused(
                    "time_over_budget", f"past {time_budget:g} s at {stage}"
                )

        self.check_time, self.by = check_time, by
        self.old, self.new = _Run(older), _Run(newer)
        if self.old.code != self.new.code:
            raise ChangesRefused(
                "changes_currency_differs", f"{self.old.code}, {self.new.code}"
            )
        self.code = self.new.code
        digits = minor_units(self.code)
        self.step = Decimal(1).scaleb(-(2 if digits is None else digits))
        self.accepted, self.limit, self.no_line = self._accepted()
        known, self.titles = _known(older.scenario, newer.scenario, self.wc)
        self.changes = self.wc.differences(self.old.si, self.new.si, known)
        # Another engine is a cause only where it was not the same for both runs.
        self.other_engine = _differ(older.versions, newer.versions)
        self.own = {}
        self.players, self.shares, self.joined = self._share()
        self.figures = {
            name: self._figure(at, name) for at, name in enumerate(self.wc.FIGURES)
        }

    def _accepted(self) -> tuple[dict | None, tuple[str, float] | None, str | None]:
        """The accepted line the newer run is held against (the scenario's own before the whole
        system's), as an amount in the runs' currency."""
        lines = self.new.built["tolerance"].get("lines") or []
        lines = sorted(lines, key=lambda one: one["for"] != "this scenario")
        if not lines:
            return None, None, "no accepted line is in force for this scenario"
        line = lines[0]
        measure = next(
            key for key, words in tolerance.WORDS.items() if words == line["measure"]
        )
        amount, _, why = tolerance._converted(self.new.result, line, self.code)
        return line, None if amount is None else (measure, float(amount)), why

    def _draw(self, si, seed: int, draws: int):
        return self.wc.figures(
            si,
            seed=seed,
            draws=draws,
            bad_year=Fraction(Decimal(self.new.result.severe_percentile)) / 100,
            limit=self.limit,
            check_time=self.check_time,
        )

    def _own_years(self, run: _Run):
        """A run's own years, drawn again by today's engine with its own seed."""
        if run not in self.own:
            self.own[run] = self._draw(run.si, int(run.result.seed), run.result.draws)
        return self.own[run]

    def _groups(self) -> list[list]:
        """The causes in their order, each with its changes; or every change by itself."""
        if self.by == BY_CHANGE:
            return [[one] for one in self.changes]
        return [
            held
            for cause in self.wc.CAUSES
            if (held := [one for one in self.changes if one.cause == cause])
        ]

    def _share(self):
        groups = self._groups()
        if len(groups) > MOST_CHANGES:
            raise ChangesRefused(
                "changes_too_many", f"{len(groups)}, at most {MOST_CHANGES}"
            )
        tight = [g for g in groups if any(one.where not in ("insurance",) for one in g)]
        rest = [g for g in groups if g not in tight]
        attempts = [
            groups,
            [[one for g in tight for one in g], *rest],
            [[one for g in groups for one in g]],
        ]
        mix = self.wc.Mix(self.old.si, self.new.si, self.changes)
        refused = None
        for at, players in enumerate(attempts):
            players = [p for p in players if p]
            if at and len(players) == len([p for p in attempts[at - 1] if p]):
                continue
            exact = len(players) <= self.wc.EXACT_CAUSES
            combinations = 2 ** len(players) if exact else self.wc.MOST_SAMPLED
            self.seed, self.draws = int(self.new.result.seed), self.new.result.draws
            while self.draws > FEWEST_DRAWS and self.draws * combinations > MOST_YEARS:
                self.draws //= 10

            def value(taken: frozenset[int], players=players):
                self.check_time("a combination of the causes")
                same = (self.seed, self.draws)
                for run, whole in (
                    (self.old, not taken),
                    (self.new, len(taken) == len(players)),
                ):
                    if whole and (int(run.result.seed), run.result.draws) == same:
                        return self._own_years(run)
                return self._draw(
                    mix.inputs([one for i in taken for one in players[i]]), *same
                )

            try:
                return players, self.wc.shares(len(players), value), at
            except ValueError as error:
                # A mix the engine's own rules do not let run: those causes are told together.
                if getattr(error, "code", None) in {
                    None,
                    *simulation_service.UNRECORDED,
                }:
                    raise
                refused = error
        raise refused

    # ------------------------------------------------ one figure

    def _money(self, value: float) -> Decimal:
        return Decimal(value).quantize(self.step, ROUND_HALF_EVEN)

    def _figure(self, at: int, name: str) -> dict:
        chance = name == self.wc.CHANCE
        whole = {
            "name": NAMES[name],
            "unit": "chance" if chance else self.code,
            "older": None,
            "newer": None,
            "change": None,
            "noise": None,
            "told": None,
            "why": None,
            "engine": None,
            "shares": [None] * len(self.players),
            "rest": None,
        }
        rounded = (
            (lambda v: Decimal(v).quantize(_STEP, ROUND_HALF_EVEN))
            if chance
            else self._money
        )
        if chance:
            if self.limit is None:
                return {**whole, "why": self.no_line}
            old, new = (
                rounded(self._own_years(self.old)[at, 0]),
                rounded(self._own_years(self.new)[at, 0]),
            )
            if self.other_engine:
                said = next(
                    (
                        one["chance_found"]
                        for one in self.old.built["tolerance"].get("lines") or []
                        if one["line"] == self.accepted["line"]
                    ),
                    None,
                )
                if not said or said[0] != said[1]:
                    return {
                        **whole,
                        "newer": decimal_text(new),
                        "why": "the older run was made by another engine and kept no exact count of its years over the line",
                    }
                old = Decimal(said[0])
        else:
            (old, why), (new, other) = self.old.figure(name), self.new.figure(name)
            if (
                name == self.wc.BAD
                and self.old.result.severe_percentile
                != self.new.result.severe_percentile
            ):
                why = "the two runs call a different year a bad one"
            if why or other:
                return {
                    **whole,
                    "older": None if old is None else str(old),
                    "newer": None if new is None else str(new),
                    "why": why or other,
                }
        engine, engine_noise = None, 0.0
        if self.other_engine:
            again = self._own_years(self.old)[at]
            engine = rounded(again[0]) - old
            if _DRAWS & set(self.other_engine):  # it drew other years
                engine_noise = 2**0.5 * float(self.wc.error_of(again))
        change = new - old
        parts = [rounded(share.value[at]) for share in self.shares.each]
        rest = change - sum(parts, engine or Decimal(0))
        same = (self.old.result.seed, self.old.result.draws) == (
            self.new.result.seed,
            self.new.result.draws,
        ) and self.draws == self.new.result.draws
        noise = (self.shares.whole.error[at] ** 2 + engine_noise**2) ** 0.5
        # The average of a loss without a finite spread has no error that would hold.
        endless = name == self.wc.AVERAGE and any(
            run.lines[run.line].get("standard_error_of_mean") is None
            for run in (self.old, self.new)
        )
        said = (lambda value, error: False) if endless else self.wc.told
        rest_noise = (
            0.0
            if same
            else (
                float(self.wc.error_of(self._own_years(self.old)[at])) ** 2
                + float(self.wc.error_of(self._own_years(self.new)[at])) ** 2
            )
            ** 0.5
        )
        text = (lambda v: decimal_text(v.quantize(_STEP))) if chance else str

        def cell(value: Decimal, error: float, moved: bool = True) -> dict:
            is_told = said(float(value), error)
            return {
                "value": text(value),
                "noise": text(rounded(self.wc.T_19 * error)),
                "told": is_told,
                "reads": MOVES_NOTHING
                if not moved
                else None
                if is_told
                else NO_DIFFERENCE,
            }

        return {
            **whole,
            "older": text(old),
            "newer": text(new),
            "change": text(change),
            "noise": text(rounded(self.wc.T_19 * noise)),
            "told": said(float(change - rest), noise),
            "why": "a cost without a finite spread: how far chance moves its average is not known"
            if endless
            else None,
            "engine": None
            if engine is None
            else cell(engine, engine_noise, engine != 0),
            "shares": [
                cell(
                    part,
                    share.error[at],
                    share.value[at] != 0.0 or share.error[at] != 0.0,
                )
                for part, share in zip(parts, self.shares.each, strict=True)
            ],
            "rest": {
                "value": text(rest),
                "why": self._rest(same, float(rest), rest_noise),
            },
        }

    def _rest(self, same: bool, rest: float, noise: float) -> str:
        if same:
            return (
                "rounding"
                if abs(rest) <= float(self.step) * (len(self.players) + 2)
                else "not explained: a run drawn again does not give its own figure"
            )
        if noise and abs(rest) > self.wc.T_19 * noise + float(self.step) * (
            len(self.players) + 2
        ):
            return "more than chance in the draw explains: its cause is not known"
        return "chance: the two runs did not draw the same simulated years"

    # ------------------------------------------------ in words

    def _before_and_after(self, one) -> dict:
        held = {"what": one.key, "kind": one.where, "older": None, "newer": None}
        if one.where in ("event", "components"):
            return {
                **held,
                "older": "in the scenario"
                if one.key in {e.loss_event_id for e in self.old.si.events}
                else "not in it",
                "newer": "in the scenario"
                if one.key in {e.loss_event_id for e in self.new.si.events}
                else "not in it",
                "findings": self.titles.get(one.key, []),
            }
        names = [one.key]
        if one.where == "timing":
            names = sorted(
                {
                    name
                    for run in (self.old, self.new)
                    for name in run.built["parameters"]
                    if name.partition(":")[2] == one.key
                }
            )
        elif one.where == "insurance":
            names = sorted(
                {
                    name
                    for run in (self.old, self.new)
                    for name, entry in run.built["parameters"].items()
                    if any(by.startswith("policy.") for by in entry["read_by"])
                }
            )
        old, new = self.old.built["parameters"], self.new.built["parameters"]
        both = [name for name in names if name in old and name in new]
        # Of several figures, those that are the same in both runs are left out.
        names = [
            name
            for name in names
            if name not in both or _range(old[name]) != _range(new[name])
        ] or names
        for side, run in (("older", self.old), ("newer", self.new)):
            told = [
                f"{name}: {_range(run.built['parameters'][name])}"
                if len(names) > 1
                else _range(run.built["parameters"][name])
                for name in names
                if name in run.built["parameters"]
            ]
            held[side] = "; ".join(told) or "not stated"
        return held

    def causes(self) -> list[dict]:
        rows = []
        if self.other_engine:
            rows.append(
                {
                    "cause": "engine",
                    "name": "A new version of the engine",
                    "changes": [
                        {
                            "what": key,
                            "kind": "version",
                            "older": str(self.old.result.versions.get(key))[:200],
                            "newer": str(self.new.result.versions.get(key))[:200],
                        }
                        for key in self.other_engine
                    ],
                    "shares": {
                        name: figure["engine"] for name, figure in self.figures.items()
                    },
                }
            )
        for at, held in enumerate(self.players):
            kinds = list(dict.fromkeys(one.cause for one in held))
            name = " and ".join(self.wc.CAUSES[kind] for kind in kinds)
            rows.append(
                {
                    "cause": kinds[0] if len(kinds) == 1 else kinds,
                    "name": name if self.by == BY_CAUSE else f"{name}: {held[0].key}",
                    "changes": [self._before_and_after(one) for one in held],
                    "shares": {
                        name: figure["shares"][at]
                        for name, figure in self.figures.items()
                    },
                }
            )
        return rows

    def sentences(self, causes: list[dict]) -> list[str]:
        average, bad, chance = (self.figures[name] for name in self.wc.FIGURES)
        return [
            _moved(average, self.code),
            f"{_moved(bad, self.code)} {_moved(chance, self.code)}",
            self._largest(causes),
        ]

    def _largest(self, causes: list[dict]) -> str:
        for name in self.wc.FIGURES:
            told = [
                (abs(Decimal(row["shares"][name]["value"])), row)
                for row in causes
                if row["shares"][name] is not None and row["shares"][name]["told"]
            ]
            if told:
                row = max(told, key=lambda one: one[0])[1]
                value = row["shares"][name]["value"]
                said = (
                    f'The largest cause is "{row["name"]}": {_signed(value, name, self.code)} '
                    f"on {NAMES[name][0].lower()}{NAMES[name][1:]}"
                )
                against = [
                    one
                    for one in told
                    if (Decimal(one[1]["shares"][name]["value"]) < 0)
                    != (Decimal(value) < 0)
                ]
                if against:
                    other = max(against, key=lambda one: one[0])[1]
                    said += f'; against it stands "{other["name"]}": {_signed(other["shares"][name]["value"], name, self.code)}'
                return f"{said}."
        return (
            "No cause moved a figure by more than chance does."
            if causes
            else "Nothing that the two runs read differs between them."
        )

    def document(self) -> dict:
        causes = self.causes()
        deployment = self.new.result.scenario.deployment
        document = {
            "schema": SCHEMA,
            "deployment": str(deployment.uuid),
            "scenario": str(self.new.result.scenario.uuid),
            "title": self.new.result.scenario.title,
            "older": self.old.served(),
            "newer": self.new.served(),
            "currency": self.code,
            "measured": {
                "older": tolerance.WORDS[self.old.line],
                "newer": tolerance.WORDS[self.new.line],
                "statement": "what stays with you: after insurance where the run holds one",
            },
            "bad_year_is": f"the loss that {decimal_text(100 - Decimal(self.new.result.severe_percentile))} of 100 simulated "
            "years pass",
            "accepted_line": None
            if self.accepted is None
            else {
                key: self.accepted[key]
                for key in (
                    "line",
                    "for",
                    "accepted_chance",
                    "amount",
                    "currency",
                    "measure",
                    "verdict",
                    "sentence",
                )
            },
            "sentences": self.sentences(causes),
            "figures": {
                name: {
                    key: figure[key]
                    for key in (
                        "name",
                        "unit",
                        "older",
                        "newer",
                        "change",
                        "noise",
                        "told",
                        "why",
                    )
                }
                for name, figure in self.figures.items()
            },
            "causes": causes,
            "rest": {name: figure["rest"] for name, figure in self.figures.items()},
            "adds_up": "each figure's change is the sum of its shares and the rest, to the last digit shown",
            "told_together": None
            if not self.joined
            else "some causes cannot be taken apart: an input of one run does not fit the other's scenario, so they are told as one",
            "how": {
                "shares": "each cause's average effect over the orders in which the old inputs are replaced by the new "
                "(Shapley value)",
                "seed": str(self.seed),
                "years": self.draws,
                "combinations": self.shares.combinations,
                "orders": "every order"
                if self.shares.orders is None
                else f"{self.shares.orders} orders drawn, each with its "
                "reverse; their error is in the noise of each share",
                "noise": "what the simulated years allow to be told, at 0.95, by leaving out each twentieth of them in turn; "
                "a smaller difference is not told as one",
            },
            "what_to_do": _what_to_do(deployment, self.new.result.scenario),
            "limits": list(LIMITS)
            + (
                []
                if self.old.served()["complete"] and self.new.served()["complete"]
                else [
                    "A part of the loss is unknown in at least one run. An unknown is not a nought: where it became known, the "
                    "loss was there before."
                ]
            ),
            "changes_a_figure": False,
        }
        document = without_credentials(document)
        document["digest"] = report.digest_of(document)
        return document


def _range(entry: Mapping) -> str:
    if entry.get("withheld"):
        return f"withheld: {entry['withheld']}"
    low, base, high = entry.get("low"), entry.get("base"), entry.get("high")
    source = str(entry.get("source_type")).lower().replace("_", " ")
    words = f"{entry.get('currency') or entry.get('unit')}, {source}"
    return (
        f"{base} {words}"
        if low == high
        else f"{low} to {high}, most likely {base} {words}"
    )


def shown(value: str, name: str, code: str) -> str:
    """An amount or a chance in words, without its sign."""
    amount = abs(Decimal(value))
    if name == "chance_over_the_line":
        return f"{decimal_text((amount * 100).quantize(Decimal('0.01')))} percentage points"
    return f"{code} {amount:,}"


def _signed(value: str, name: str, code: str) -> str:
    return f"{'less' if Decimal(value) < 0 else 'more'} by {shown(value, name, code)}"


def _moved(figure: dict, code: str) -> str:
    name = figure["name"]
    if figure["change"] is None:
        return f"{name}: not known, {figure['why']}."
    chance = figure["unit"] == "chance"

    def at(value: str) -> str:
        return (
            f"{decimal_text((Decimal(value) * 100).quantize(Decimal('0.01')))} %"
            if chance
            else f"{code} {Decimal(value):,}"
        )

    ends = f"{at(figure['older'])} then, {at(figure['newer'])} now"
    if figure["told"] is False:
        return f"{name}: {NO_DIFFERENCE} ({ends})."
    way = "fell" if Decimal(figure["change"]) < 0 else "rose"
    return f"{name} {way} from {at(figure['older'])} to {at(figure['newer'])}."


def _what_to_do(deployment, scenario) -> list[dict]:
    """Where to go from here: the best repairs for a sum, from a list that holds this scenario."""
    base = {"uuid": deployment.uuid}
    lists = RepairList.objects.filter(deployment=deployment).order_by("-id")
    mine = next(
        (
            row
            for row in lists[:50]
            if row.holds()
            and any(
                effect["scenario"] == str(scenario.uuid)
                for one in row.said["options"]
                for effect in one["effects"]
            )
        ),
        None,
    )
    if mine is not None:
        return [
            {
                "says": "Ask which of the recorded repairs lower this loss the most for the money you have.",
                "method": "POST",
                "link": reverse(
                    "deployment-economics-repairs-best",
                    kwargs={**base, "repairs": mine.uuid},
                ),
            }
        ]
    return [
        {
            "says": "Record the repairs you could buy for this scenario; then ask which lower the loss the most for the money "
            "you have.",
            "method": "POST",
            "link": reverse("deployment-economics-repairs", kwargs=base),
        }
    ]


def compared(
    older: SimulationResult,
    newer: SimulationResult,
    *,
    by: str = BY_CAUSE,
    time_budget: float,
) -> dict:
    """The comparison of two runs :func:`pair` gave, as JSON. It draws: call it in a run slot."""
    return _Comparison(older, newer, by=by, time_budget=time_budget).document()


__all__ = [
    "BY_CAUSE",
    "BY_CHANGE",
    "NAMES",
    "NO_DIFFERENCE",
    "REFUSALS",
    "SCHEMA",
    "ChangesRefused",
    "compared",
    "pair",
    "shown",
]
