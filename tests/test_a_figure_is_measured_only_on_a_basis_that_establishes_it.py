"""A booked figure is served as measured only on a basis that establishes it (Mythos-Core#93).

Since the format wave a measure's basis may be any of the status vocabulary's four bases
(``mythos_core.status.BASES``: observed, inferred, reported, simulated) beside the lexicon's
evidence types and a snapshot reference (``mythos_core.measures``). Bundle 4 served a
measure of a booked kind as ``measured`` whatever it rested on. A figure its publisher
REPORTED and nobody else saw, one a lab or a dry run SIMULATED, or one INFERRED from
something else is not a booking anybody saw: it is served ``unknown``, never ``measured``.
A snapshot reference (the only basis this service builds a measure on today) and an
``observed`` basis still read ``measured``. The basis is served as it is: a reference as
its two fields, as before; a word as the word.
"""

from __future__ import annotations

from decimal import Decimal

import pytest
from mythos_core import measures
from mythos_core import status as core_status
from mythos_core.persona import lexicon

from assurance.economics import exposure_measures as em


def _booked_on(basis, kind=measures.CONFIRMED_LOSS):
    measure = measures.Measure(
        kind=kind,
        amount=measures.Money(Decimal("10.00"), "USD"),
        period=measures.Period("2026-01-01", "2026-03-31"),
        cumulative=False,
        basis=basis,
        source="filing/10-Q",
    )
    return em.Figure("Test", f"{kind} on {basis}", "USD 10.00", kind, measure, None)


#: Every word the core takes as a measure's basis that is not ``observed``.
NOT_OBSERVED = sorted({*core_status.BASES, *lexicon.EVIDENCE_TYPES} - {core_status.OBSERVED})


def test_the_core_takes_the_two_new_bases_as_a_measures_basis():
    assert core_status.BASES == ("observed", "inferred", "reported", "simulated")
    assert em.OBSERVED_BASIS == core_status.OBSERVED
    assert {"reported", "simulated", "inferred"} <= set(NOT_OBSERVED)
    for basis in core_status.BASES:
        assert _booked_on(basis).measure.basis == basis


@pytest.mark.parametrize("kind", measures.BOOKED_KINDS)
@pytest.mark.parametrize("basis", NOT_OBSERVED)
def test_a_booked_kind_on_a_basis_that_is_not_observed_is_never_measured(kind, basis):
    (entry,) = em.served([_booked_on(basis, kind)])
    assert entry["standing"] == em.UNKNOWN, entry
    assert entry["measure"]["basis"] == basis
    # Its unit and its period are still said: only its standing is not claimed.
    assert (entry["unit"], entry["period"]) == ("USD", {"start": "2026-01-01", "end": "2026-03-31"})


@pytest.mark.parametrize("kind", measures.BOOKED_KINDS)
def test_a_booked_kind_on_an_observed_basis_or_a_snapshot_is_measured(kind):
    observed = _booked_on(core_status.OBSERVED, kind)
    snapshot = _booked_on(measures.SourceReference("ledger:2026-q1", "sha256:" + "cd" * 32), kind)
    first, second = em.served([observed, snapshot])
    assert first["standing"] == second["standing"] == em.MEASURED
    assert first["measure"]["basis"] == "observed"
    assert second["measure"]["basis"] == {"snapshot_id": "ledger:2026-q1", "content_hash": "sha256:" + "cd" * 32}


def test_a_basis_that_is_not_exactly_the_word_observed_establishes_nothing():
    class Observed(str):
        pass

    assert em.basis_establishes_a_booking(core_status.OBSERVED)
    for basis in (Observed("observed"), "Observed", "observed ", None, b"observed", ("observed",)):
        assert not em.basis_establishes_a_booking(basis), basis


def test_a_planned_expense_is_never_measured_and_never_added_to_what_was_spent():
    """The core books no plan (Mythos-Core#99): what somebody intends to spend is an estimate,
    observed basis or not, and it does not add to an expense."""
    assert measures.PLANNED_EXPENSE not in measures.BOOKED_KINDS
    for basis in (core_status.OBSERVED, "reported", measures.SourceReference("plan:2026-q1", "sha256:" + "cd" * 32)):
        planned = _booked_on(basis, measures.PLANNED_EXPENSE)
        (entry,) = em.served([planned])
        assert entry["standing"] == em.ESTIMATED, entry
        assert em.why_not_added([planned, _booked_on(basis, measures.REMEDIATION_EXPENSE)]) == "kind_mismatch"


def test_a_modelled_exposure_stays_estimated_whatever_it_rests_on():
    for basis in core_status.BASES:
        figure = _booked_on(basis, measures.MODELED_EXPOSURE)
        (entry,) = em.served([figure])
        assert entry["standing"] == em.ESTIMATED, basis
