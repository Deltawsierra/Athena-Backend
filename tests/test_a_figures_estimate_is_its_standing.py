"""A served economics figure's ``estimate`` is exactly ``standing == "estimated"`` (bundle 6,
piece 3).

The ROI document's figure entries carry both ``standing`` (bundle 4, item 53:
``measured``, ``estimated`` or ``unknown``) and the older ``estimate``, which the console
reads. ``estimate`` was true only for the option's stated cost, so every modelled
exposure served ``standing: "estimated"`` beside ``estimate: false``: two statements
that read as contradicting. ``standing`` is the one statement; ``estimate`` is kept, and
is now exactly whether the standing is ``estimated``, for every figure kind served.

Every figure is SYNTHETIC / ILLUSTRATIVE.
"""

from __future__ import annotations

import pytest
from mythos_core import measures

from assurance.economics import exposure_measures as em
from assurance.economics import remediation_service, roi_measures
from tests.test_economics_remediation import _service_runs, option_body
from tests.test_every_economics_figure_says_its_unit_period_and_standing import _booked, deployment, people  # noqa: F401
from tests.test_every_exposure_figure_says_its_kind import RUN


def _agrees(entries):
    assert entries, "no figure served"
    for entry in entries:
        assert entry["estimate"] is (entry["standing"] == em.ESTIMATED), entry


#: Every figure kind a served entry can carry: each of the core's measure kinds, and a
#: kind that is not established.
KINDS = [*measures.MEASURE_KINDS, em.UNKNOWN]


@pytest.mark.parametrize("kind", KINDS)
def test_every_figure_kind_serves_estimate_as_its_standing_says(kind):
    figures = []
    if kind == em.UNKNOWN:
        figures.append(em.not_established("Assumptions", "x", "low 1, base 2, high 3 USD", "no kind is established"))
    elif kind == measures.MODELED_EXPOSURE:
        figures.append(em.modeled(RUN, "ROI", "reduction", "1.00"))
    else:
        figures.append(_booked(kind=kind))
        run = em.ModelRun("USD", None, RUN.snapshot_id, RUN.content_hash, RUN.source)
        figures.append(em.held(kind, run, "Test", "not a measure", "1.00"))
    served = roi_measures.served(figures)
    _agrees(served)
    assert {entry["kind"] for entry in served} == {kind}


def test_a_modelled_exposure_is_served_as_an_estimate():
    (entry,) = roi_measures.served([em.modeled(RUN, "ROI", "reduction", "1.00")])
    assert (entry["standing"], entry["estimate"]) == (em.ESTIMATED, True)


@pytest.mark.django_db
def test_every_figure_of_the_roi_document_serves_estimate_as_its_standing_says(deployment, people):  # noqa: F811
    scenario, _option, _current, residual = _service_runs(deployment, people, option_body("0.5"), draws=10_000)
    entries = remediation_service.roi_document(scenario, residual)["measures"]
    _agrees(entries)
    assert {entry["kind"] for entry in entries} >= {measures.MODELED_EXPOSURE, measures.REMEDIATION_EXPENSE}
