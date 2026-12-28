"""The stored reading of a result's simulated years, and its bad-year figure under a lighter
and a heavier tail: the thin Django half of :mod:`.engine.tail_shapes`.

:func:`issue_reading` gives the reading recorded for a completed result, or makes it on the
run's own draws and records it, once per result. It is called inside the simulate request,
after the card, the series and the receipt, within that request's run slot
(:mod:`.capacity`) and what is left of its deadline. Where it was not made, nothing is
recorded, the answer and the report say that it was not computed, and the run's own figure
stands as it is. **Never raises.** No stop reads it. :func:`served` shows a stored reading and
runs nothing; it never replaces the figure of the run.
"""

from __future__ import annotations

import time
from decimal import Decimal

from django.db import IntegrityError

from .charts_service import TIME_BUDGET_SECONDS, ChartsOutcome
from .models import SIMULATION_COMPLETED, EconomicsRefused, SimulationResult, TailReading

NOT_COMPUTED = (
    "not computed for this result: no reading of its simulated years is recorded. Simulating it again with the same "
    "seed returns the same result and records one"
)
LINE_NAMES = {"gross_cash": "before insurance", "retained_cash": "after insurance"}


def issue_reading(result: SimulationResult, *, time_budget: float = TIME_BUDGET_SECONDS) -> ChartsOutcome:
    """The reading of ``result``: the one recorded, or one made and recorded now."""
    try:
        return _issue(result, time_budget)
    except MemoryError:
        return ChartsOutcome(None, False, "memory_exhausted", "the reading could not hold its values")
    except Exception as error:  # noqa: BLE001 - never raises: a fault is returned with its code
        return ChartsOutcome(None, False, getattr(error, "code", "reading_failed"), f"{type(error).__name__}: {error}")


def _issue(result: SimulationResult, time_budget: float) -> ChartsOutcome:
    found = TailReading.objects.filter(simulation=result).first()
    if found is not None:
        return ChartsOutcome(found, False)
    if result.status != SIMULATION_COMPLETED:
        return ChartsOutcome(None, False, "result_not_completed", f"refused: {result.refusal_code}")
    from . import simulation_service
    from .engine import scenario_simulation, tail_shapes

    clock = time.monotonic()

    def check_time(stage: str) -> None:
        if time.monotonic() - clock > time_budget:
            raise scenario_simulation.ScenarioSimulationRefused("time_over_budget", f"past {time_budget:g} s at {stage}")

    reading = tail_shapes.reading(
        simulation_service.load_input_of(result), seed=int(result.seed), draws=result.draws,
        severe_percentile=Decimal(result.severe_percentile), input_digest=result.input_digest,
        outcomes_sha256=result.record["outcomes_sha256"], check_time=check_time,
    )
    row = TailReading(deployment_id=result.deployment_id, simulation=result, reading=reading)
    try:
        row.save()
    except (IntegrityError, EconomicsRefused):
        found = TailReading.objects.filter(simulation=result).first()
        if found is None:
            raise
        return ChartsOutcome(found, False)
    return ChartsOutcome(row, True)


def reading_of(result: SimulationResult) -> tuple[dict | None, str | None]:
    """``(the stored reading, None)`` where it is this result's and unchanged, or
    ``(None, why not)``."""
    row = TailReading.objects.filter(simulation=result).first()
    if row is None:
        return None, NOT_COMPUTED
    named = (row.reading.get("input_digest"), row.reading.get("outcomes_sha256"))
    if not row.holds() or named != (result.input_digest, (result.record or {}).get("outcomes_sha256")):
        return None, "the stored reading of this result does not verify, so it is not shown"
    return row.reading, None


def _said(figure: Decimal, others: list[Decimal], band: list[Decimal], shown, code: str) -> tuple[str | None, str]:
    """The share of the figure that rests on the shape, and the one plain sentence."""
    moved = max(abs(other - figure) for other in others)
    if moved == 0:
        return "0", "Both other shapes of the tail give the same figure: it does not rest on the shape we chose."
    if figure == 0:
        return None, (
            f"The figure is nought, and {code} {shown(max(others))} with another shape: it rests on the shape we chose."
        )
    share = format((moved / figure * 100).quantize(Decimal("0.1")), "f")
    sentence = (
        f"With every value you stated unchanged, another shape of the tail moves this figure by up to {code} "
        f"{shown(moved)}, {share} % of it: that part rests on the shape we chose and not on what you stated."
    )
    if band[0] <= min(others) and max(others) <= band[1]:
        sentence += " The move is no larger than the simulation's own uncertainty."
    return share, sentence


def served(result: SimulationResult, shown, code: str) -> dict:
    """The two other shapes beside the run's own figure, for each line, or why not."""
    reading, why = reading_of(result)
    if reading is None:
        return {"not_reported": why}
    lines = {}
    for line, name in LINE_NAMES.items():
        held = reading["lines"].get(line)
        if held is None:
            lines[line] = None
            continue
        figure, lighter, heavier = (Decimal(held[key]) for key in ("figure", "lighter", "heavier"))
        band = [Decimal(edge) for edge in held["band"]]
        share, sentence = _said(figure, [lighter, heavier], band, shown, code)
        lines[line] = {
            "name": name, "figure": shown(held["figure"]), "lighter": shown(held["lighter"]),
            "heavier": shown(held["heavier"]), "band": [shown(edge) for edge in held["band"]],
            "share_resting_on_the_shape_percent": share, "sentence": sentence,
        }
    return {
        "severe_percentile": reading["severe_percentile"],
        "seed": reading["seed"],
        "draws": reading["draws"],
        "replaces_the_figure": False,
        "shapes": {"weight_factor": reading["weight_factor"], "tail_index_step": reading["tail_index_step"]},
        "changed": reading["changed"],
        "kept": reading["kept"],
        "lines": lines,
    }


__all__ = ["NOT_COMPUTED", "issue_reading", "reading_of", "served"]
