"""The vectorised twins of the formula catalogue (phase E2, MVP step 7b;
``docs/economics/spec-v1.md``, section 25.3).

Each formula of :data:`.formulas.CATALOGUE` that a simulation may evaluate has a
twin here, keyed by the same formula id and version: the same expression, in
binary64, over arrays of draws (one value per draw of every input). The Decimal
formula stays the source of truth. A twin is proven equal to its formula at the
step-4 known-answer fixtures and at random points drawn at fixed seeds, within
:data:`RELATIVE_TOLERANCE` (``tests/test_economics_scenario_simulation.py``), its
complement (``1 - recovery_rate``), clipping (``min`` with a cap) and the
direction of every input included.

A formula with no twin is refused by name (:class:`TwinMissing`): nothing falls
back to an approximation, and a new formula version needs a new twin and its proof
before a simulation reads it.

Every twin is a sum and product of non-negative inputs, a ``1 - ratio``, a ``min``,
in those that read a daily count over hours a division by 24 and, in the one that sums
over months, a ``floor``: no ``exp``, ``log`` or ``pow``, so a twin's result is the same on every IEEE-754 platform (section
23.8). A twin never writes to its inputs (they are the
read-only draw vectors) and returns a new float64 array.

Pure: no Django, no database, no I/O.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from types import MappingProxyType

import numpy as np

#: The version of the twins as a set: a change to any twin's arithmetic (its
#: order of operations included) is a new version, recorded with every run.
TWINS_VERSION = 1

#: How close a twin is to its Decimal formula: ``|twin - formula| <= tolerance x
#: |formula|``, with the formula evaluated in Decimal at the very binary64 values
#: the twin read (so the tolerance measures the twin's arithmetic, not the
#: rounding of a Decimal input to binary64, which every draw has anyway). A twin
#: makes at most ten roundings of half a unit in the last place (2^-53 each),
#: about 1.1e-15 relative; the tolerance leaves a margin of about ninety.
#: Where the formula gives exactly zero, the twin gives exactly zero.
RELATIVE_TOLERANCE = Decimal("1E-13")


class TwinMissing(LookupError):
    """A formula id and version with no vectorised twin."""

    def __init__(self, formula_id, version):
        self.formula_id = formula_id
        self.version = version
        super().__init__(f"{formula_id!r} version {version!r} has no vectorised twin")


@dataclass(frozen=True)
class Twin:
    """The vectorised twin of one formula: its id and version and the function
    that evaluates it over arrays of draws, one array per input, by input name."""

    formula_id: str
    version: int
    calculate: Callable[[Mapping[str, np.ndarray]], np.ndarray] = field(repr=False, compare=False)

    @property
    def key(self) -> tuple[str, int]:
        return (self.formula_id, self.version)

    def __call__(self, values: Mapping[str, np.ndarray]) -> np.ndarray:
        return np.asarray(self.calculate(values), dtype=np.float64)


def _complement(ratio):
    """``1 - ratio``: what is NOT recovered. Exact in binary64 for a ratio from
    one half to one (Sterbenz), and within half an ulp below it."""
    return np.subtract(1.0, ratio, dtype=np.float64)


def _grown_share_months(worsening, months):
    """:func:`.formulas._grown_share_months` over arrays. A quotient that rounds across
    a whole number moves one month between the two parts of the sum, where both give
    that month the same share to the last place."""
    whole = np.floor(months)
    full = np.divide(1.0, worsening, out=np.full_like(worsening, np.inf, dtype=np.float64), where=np.greater(worsening, 0))
    grows = np.minimum(whole, np.floor(full))
    begun = (months - whole) * np.minimum(1.0, worsening * (whole + 1.0))
    return worsening * grows * (grows + 1.0) / 2 + (whole - grows) + begun


def _twins() -> tuple[Twin, ...]:
    return (
        Twin(
            "repeat_loss",
            1,
            # repeat_count x loss_per_event x (1 - recovery_rate)
            lambda v: v["loss_per_event"] * (v["repeat_count"] * _complement(v["recovery_rate"])),
        ),
        Twin(
            "repeat_in_window",
            1,
            # transactions_per_day / 24 x window_hours x success_rate x value_per_transaction x (1 - recovery_rate)
            lambda v: v["value_per_transaction"]
            * ((v["transactions_per_day"] / 24.0) * v["window_hours"] * v["success_rate"] * _complement(v["recovery_rate"])),
        ),
        Twin(
            "interruption",
            1,
            # interruption_hours x value_per_hour
            lambda v: v["value_per_hour"] * v["interruption_hours"],
        ),
        Twin(
            "fixed_plus_hours",
            1,
            # fixed_cost + hourly_rate x hours
            lambda v: v["fixed_cost"] + v["hourly_rate"] * v["hours"],
        ),
        Twin(
            "per_affected_plus_fixed",
            1,
            # affected x unit_cost + fixed_cost
            lambda v: v["unit_cost"] * v["affected"] + v["fixed_cost"],
        ),
        Twin(
            "per_affected",
            1,
            # affected x amount_per_affected
            lambda v: v["amount_per_affected"] * v["affected"],
        ),
        Twin(
            "support_contacts",
            1,
            # affected x contact_rate x handling_hours x loaded_rate
            lambda v: v["loaded_rate"] * (v["affected"] * v["contact_rate"] * v["handling_hours"]),
        ),
        Twin(
            "capped_credit",
            1,
            # min(credit_per_hour x breach_hours, contract_cap)
            lambda v: np.minimum(v["credit_per_hour"] * v["breach_hours"], v["contract_cap"]),
        ),
        Twin(
            "replacement_share",
            1,
            # replacement_cost x share_compromised
            lambda v: v["replacement_cost"] * v["share_compromised"],
        ),
        Twin(
            "churned_margin",
            1,
            # customers x churn_rate x margin_per_customer_per_year x recovery_years
            lambda v: v["margin_per_customer_per_year"] * (v["customers"] * v["churn_rate"] * v["recovery_years"]),
        ),
        Twin(
            "premium_increase",
            1,
            # premium_increase_per_year x years
            lambda v: v["premium_increase_per_year"] * v["years"],
        ),
        Twin(
            "lump_sum",
            1,
            # amount: a copy, never the read-only draw vector itself
            lambda v: np.array(v["amount"], dtype=np.float64, copy=True),
        ),
        Twin(
            "share_price_reaction",
            1,
            # market_capitalisation x price_decline
            lambda v: v["market_capitalisation"] * v["price_decline"],
        ),
        # The industry packs' formulas (E7, spec section 37). A twin added for a new
        # formula leaves every earlier twin's arithmetic as it was: TWINS_VERSION is
        # unchanged, so no recorded run reads another twin.
        Twin(
            "throughput_loss",
            1,
            # units_per_day / 24 x hours x affected_share x amount_per_unit
            lambda v: v["amount_per_unit"] * ((v["units_per_day"] / 24.0) * v["hours"] * v["affected_share"]),
        ),
        Twin(
            "share_of_units",
            1,
            # units x affected_share x amount_per_unit
            lambda v: v["amount_per_unit"] * (v["units"] * v["affected_share"]),
        ),
        Twin(
            "share_of_units_value",
            1,
            # units x affected_share x amount_per_unit x value_share
            lambda v: v["amount_per_unit"] * (v["units"] * v["affected_share"] * v["value_share"]),
        ),
        Twin(
            "excess_over_expected",
            1,
            # units x affected_share x amount_per_unit x expected_ratio x excess_share
            lambda v: v["amount_per_unit"]
            * (v["units"] * v["affected_share"] * v["expected_ratio"] * v["excess_share"]),
        ),
        Twin(
            "per_unit_response",
            1,
            # units x cost_per_unit
            lambda v: v["cost_per_unit"] * v["units"],
        ),
        Twin(
            "churned_share_margin",
            1,
            # units x affected_share x churn_rate x margin_per_unit_per_year x recovery_years
            lambda v: v["margin_per_unit_per_year"]
            * (v["units"] * v["affected_share"] * v["churn_rate"] * v["recovery_years"]),
        ),
        Twin(
            "share_of_spend",
            1,
            # hours x spend_per_hour x added_share
            lambda v: v["spend_per_hour"] * (v["hours"] * v["added_share"]),
        ),
        # The AI loss pack's (spec, section 37.17).
        Twin(
            "capped_use_in_window",
            1,
            # min(units_per_day / 24 x window_hours x billed_share x price_per_unit, spending_cap) x (1 - recovery_rate)
            lambda v: np.minimum(
                v["price_per_unit"] * ((v["units_per_day"] / 24.0) * v["window_hours"] * v["billed_share"]),
                v["spending_cap"],
            )
            * _complement(v["recovery_rate"]),
        ),
        Twin(
            "growing_error",
            1,
            # decisions_per_month x (sum of min(1, k x worsening_per_month) over months_unnoticed) x cost_per_wrong_decision
            lambda v: v["cost_per_wrong_decision"]
            * (v["decisions_per_month"] * _grown_share_months(v["worsening_per_month"], v["months_unnoticed"])),
        ),
    )


#: Every twin, by ``(formula_id, version)``. Read-only.
TWINS: Mapping[tuple[str, int], Twin] = MappingProxyType({t.key: t for t in _twins()})


def twin(formula_id: str, version: int) -> Twin:
    """The twin of ``formula_id`` at ``version``; :class:`TwinMissing` otherwise,
    never an approximation."""
    found = TWINS.get((formula_id, version)) if isinstance(formula_id, str) and type(version) is int else None
    if found is None:
        raise TwinMissing(formula_id, version)
    return found


__all__ = ["RELATIVE_TOLERANCE", "TWINS", "TWINS_VERSION", "Twin", "TwinMissing", "twin"]
