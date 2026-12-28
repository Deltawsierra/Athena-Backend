"""The same scenario with ONE figure replaced: what a newer starting value or a newer price would
change, before anybody takes it over (``docs/economics/spec-v1.md``, sections 61 and 62).

:func:`with_figure` gives the inputs with one parameter in the place of another of the same name and
unit. A distribution stated for the older figure is of that figure, so it goes with it. A figure that
goes into a derived one, a term of the insurance or a frequency is refused: those are not replaced
here. :func:`compared` draws both with one seed, by the functions of "what changed"
(:mod:`.what_changed`), so what is the same in both draws the same years, and says of each difference
whether it can be told from the noise of the draw.

It changes no stored figure. It imports numpy with the simulation; no Django, no database, no clock.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction

from . import scenario_simulation as ss
from . import what_changed as wc
from .formulas import evaluate
from .loss import LossEvent
from .money import Money
from .parameters import Parameter

REFUSALS: Mapping[str, str] = {
    "instead_not_a_cost_figure": "this figure is not read by itself by any cost of the scenario, so it is not replaced here",
    "instead_another_kind": "the figure offered is of another unit or currency than the one in the scenario",
    "instead_nothing_newer": "nothing newer than what this figure rests on is on record for it",
}


class InsteadRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail or REFUSALS[code]
        super().__init__(f"{code}: {self.detail}")


def with_figure(
    si: ss.ScenarioInput, new: Parameter, form: ss.StatedDistribution | None = None
) -> ss.ScenarioInput:
    """``si`` with ``new``, and the distribution ``form`` stated for it, in the place of the figure of its name."""
    held = {
        cited.parameter.name: cited.parameter
        for event in si.events
        for c in event.components
        for cited in c.inputs
    }
    old = held.get(new.name)
    if (
        old is None
        or new.name in si.derived
        or any(one.name == new.name for of in si.derived.values() for one in of)
    ):
        raise InsteadRefused("instead_not_a_cost_figure", new.name)
    if old.unit is not new.unit or old.currency != new.currency:
        raise InsteadRefused("instead_another_kind", new.name)

    # As if it had been stated when the older one was: the costs are reckoned as of the scenario's own day.
    new = replace(new, effective_date=old.effective_date, fresh_until=old.fresh_until)

    def figure(parameter: Parameter) -> Parameter:
        return (
            new if parameter.name == new.name else replace(parameter, parameter_id="")
        )

    events = tuple(
        LossEvent(
            event.loss_event_id,
            event.currency,
            tuple(
                evaluate(
                    c.component_id,
                    c.family,
                    c.formula.formula_id,
                    c.formula.version,
                    {cited.input.name: figure(cited.parameter) for cited in c.inputs},
                    as_of=c.as_of,
                )
                for c in event.components
            ),
        )
        for event in si.events
    )
    stated = {name: held for name, held in si.stated.items() if name != new.name}
    return replace(
        si, events=events, stated=stated if form is None else {**stated, new.name: form}
    )


def compared(
    si: ss.ScenarioInput,
    new: Parameter,
    form: ss.StatedDistribution | None = None,
    *,
    seed: int,
    draws: int,
    severe_percentile: Decimal,
    check_time: Callable[[str], None] = lambda stage: None,
) -> dict:
    """The average and the bad year of what stays with the customer, now and with ``new``."""
    ask = {
        "seed": seed,
        "draws": draws,
        "bad_year": Fraction(severe_percentile) / 100,
        "limit": None,
        "check_time": check_time,
    }
    now, then = wc.figures(si, **ask), wc.figures(with_figure(si, new, form), **ask)
    moved = then - now
    errors = wc.error_of(moved)

    def shown(value: float) -> str:
        return f"{Money(Decimal(repr(float(value))), si.currency).display_amount():f}"

    def block(at: int) -> dict:
        told = bool(wc.told(float(moved[at, 0]), float(errors[at])))
        return {
            "now": shown(now[at, 0]),
            "then": shown(then[at, 0]),
            "difference": shown(moved[at, 0]),
            "can_be_told": told,
            "says": None if told else "no difference that can be told",
        }

    return {
        "currency": si.currency,
        "draws": draws,
        "seed": str(seed),
        "after_insurance": si.insured,
        "average_year": block(0),
        "bad_year": {"percentile": format(severe_percentile, "f"), **block(1)},
        "changes_a_figure": False,
    }


__all__ = ["REFUSALS", "InsteadRefused", "compared", "with_figure"]
