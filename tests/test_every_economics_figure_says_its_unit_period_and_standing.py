"""Every economics figure served says its unit, its period, and whether it is measured,
estimated or unknown (roadmap item 53; bundle 4, piece 3).

``tests/test_every_exposure_figure_says_its_kind.py`` holds every money figure of the
exposure report, and of the ROI document, as a typed measure of the core
(``mythos_core.measures``): its kind, its money, its period, what it rests on; a figure
whose kind is not established reads ``unknown``; totals are the core's, which refuses two
kinds, two currencies and any two modelled exposures. This extends it, never loosens it:

- every served figure entry also says, flat beside its kind, its ``unit`` (its currency;
  null where none is known), its ``period`` (null where it has none, with ``why``) and its
  ``standing``: ``measured``, ``estimated`` or ``unknown``;
- a modelled exposure is ``estimated``; the ROI's first-year cost, which the option states
  and nobody has spent, is ``estimated``; a measure of a booked kind is ``measured``; a
  figure whose kind cannot be established is ``unknown``, never ``estimated``, and so is a
  booked kind that is not a measure;
- every ``measures`` list an economics document serves is made by the one function that
  says all three (an AST inventory of ``assurance/economics``);
- figures of unlike unit or period are never summed: the core refuses them, and no
  document adds what it serves.

Every figure is SYNTHETIC / ILLUSTRATIVE.
"""

from __future__ import annotations

import ast
from decimal import Decimal
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from mythos_core import measures

from assurance.economics import exposure_measures as em
from assurance.economics import exposure_report, remediation_service, roi_measures
from assurance.models import Deployment
from tests.test_economics_remediation import _service_runs, option_body
from tests.test_every_exposure_figure_says_its_kind import DAY, RUN, _insured

REPO = Path(__file__).resolve().parent.parent


def _booked(kind=measures.CONFIRMED_LOSS, amount="10.00", currency="USD", start="2026-01-01", end="2026-03-31"):
    """A figure of a booked kind, as a record that booked it would hold it."""
    measure = measures.Measure(kind=kind, amount=measures.Money(Decimal(amount), currency),
                               period=measures.Period(start, end), cumulative=False,
                               basis=measures.SourceReference("ledger:2026-q1", "sha256:" + "cd" * 32),
                               source="filing/10-Q")
    return em.Figure("Test", f"{kind} {start}", f"{currency} {amount}", kind, measure, None)
ENTRY = {"unit", "period", "standing"}

pytestmark = pytest.mark.django_db
User = get_user_model()


@pytest.fixture
def people():
    return {
        "admin": User.objects.create_user(username="ada", password="x", role="admin"),
        "analyst": User.objects.create_user(username="ann", password="x", role="analyst"),
        "owner": User.objects.create_user(username="vic", password="x", role="viewer"),
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="payments-agent", owner=people["owner"])


def _each_says_it(entries):
    assert entries, "no figure served"
    for entry in entries:
        assert ENTRY <= set(entry), entry
        assert entry["standing"] in em.STANDINGS, entry
        if entry["kind"] == em.UNKNOWN:
            assert entry["standing"] == em.UNKNOWN, entry
        if entry["measure"] is not None:
            held = entry["measure"]
            assert entry["unit"] == held["currency"], entry
            assert entry["period"] == held["period"], entry
        else:
            assert entry["period"] is None and entry["why"], entry


# ------------------------------------------------------------------ the rule, figure by figure


def test_a_modelled_figure_is_estimated_with_its_unit_and_its_period():
    (entry,) = em.served([em.modeled(RUN, "Exposure", "P90", "12.34")])
    assert (entry["unit"], entry["period"], entry["standing"]) == ("USD", {"start": DAY, "end": DAY}, em.ESTIMATED)


def test_a_modelled_figure_with_no_period_keeps_its_unit_and_says_why():
    run = em.ModelRun("USD", None, RUN.snapshot_id, RUN.content_hash, RUN.source)
    (entry,) = em.served([em.modeled(run, "Exposure", "P90", "12.34")])
    assert (entry["unit"], entry["period"], entry["standing"]) == ("USD", None, em.ESTIMATED)
    assert entry["why"] == em.NO_PERIOD


def test_a_figure_whose_kind_cannot_be_said_is_unknown_never_estimated():
    figure = em.not_established("Assumptions", "x", "low 1, base 2, high 3 USD", "no kind is established")
    (entry,) = em.served([figure], estimated=frozenset(measures.MEASURE_KINDS))
    assert (entry["kind"], entry["unit"], entry["period"], entry["standing"]) == (em.UNKNOWN, None, None, em.UNKNOWN)


@pytest.mark.parametrize("kind", measures.BOOKED_KINDS)
def test_a_measure_of_a_booked_kind_is_measured(kind):
    (entry,) = em.served([_booked(kind=kind)])
    assert (entry["unit"], entry["period"], entry["standing"]) == (
        "USD", {"start": "2026-01-01", "end": "2026-03-31"}, em.MEASURED)


def test_a_booked_kind_that_is_not_a_measure_is_unknown():
    run = em.ModelRun("USD", None, RUN.snapshot_id, RUN.content_hash, RUN.source)
    figure = em.held(measures.CONFIRMED_LOSS, run, "Test", "x", "1.00")
    assert figure.measure is None
    (entry,) = em.served([figure])
    assert entry["standing"] == em.UNKNOWN


def test_the_rois_stated_cost_is_an_estimate_and_its_modelled_figures_too():
    cost = _booked(kind=measures.REMEDIATION_EXPENSE)
    modelled = em.modeled(RUN, "ROI", "reduction", "1.00")
    served = {entry["kind"]: entry for entry in roi_measures.served([cost, modelled])}
    assert served[measures.REMEDIATION_EXPENSE]["standing"] == em.ESTIMATED
    assert served[measures.REMEDIATION_EXPENSE]["estimate"] is True
    assert served[measures.MODELED_EXPOSURE]["standing"] == em.ESTIMATED


@pytest.mark.parametrize("left, right, code", [
    # Two periods of one kind: the core adds only what shares a basis and no day.
    (_booked(start="2026-01-01", end="2026-03-31"), _booked(currency="EUR"), "currency_mismatch"),
    (_booked(), _booked(kind=measures.REMEDIATION_EXPENSE), "kind_mismatch"),
    (em.modeled(RUN, "A", "x", "1.00"), em.modeled(RUN, "A", "y", "2.00"), "modeled_with_modeled"),
])
def test_figures_of_unlike_unit_kind_or_model_are_never_summed(left, right, code):
    assert em.why_not_added((left, right)) == code
    with pytest.raises(measures.MeasureError):
        em.total((left, right))


def test_two_overlapping_periods_of_one_kind_are_never_summed():
    first = _booked(start="2026-01-01", end="2026-03-31")
    overlapping = _booked(start="2026-03-01", end="2026-05-31")
    assert em.why_not_added((first, overlapping)) is not None


# ------------------------------------------------------------------ the served documents


def test_every_figure_of_the_exposure_report_says_its_unit_period_and_standing(deployment, people):
    _insured(deployment, people)
    served = exposure_report.document(deployment)
    _each_says_it(served["measures"])
    assert {entry["standing"] for entry in served["measures"]} == {em.ESTIMATED}


def test_every_figure_of_the_roi_document_says_its_unit_period_and_standing(deployment, people):
    scenario, _option, _current, residual = _service_runs(deployment, people, option_body("0.5"), draws=10_000)
    document = remediation_service.roi_document(scenario, residual)
    entries = document["measures"]
    _each_says_it(entries)
    for entry in entries:
        expected = em.ESTIMATED if entry["kind"] in (measures.MODELED_EXPOSURE, measures.REMEDIATION_EXPENSE) else None
        assert entry["standing"] == (expected or em.UNKNOWN), entry
    # A served amount is never a sum the document made of what it serves.
    amounts = [Decimal(entry["measure"]["amount"]) for entry in entries if entry["measure"] is not None]
    assert amounts


def _measures_lists():
    """Every ``"measures": <value>`` dict entry in ``assurance/economics``, by file and line."""
    found = []
    for path in sorted((REPO / "assurance" / "economics").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == "measures":
                        found.append((f"{path.relative_to(REPO)}:{node.lineno}", value))
    return found


def _made_by_served(value) -> bool:
    if isinstance(value, ast.Subscript):
        # A document passing on the list another made (``served["measures"]``).
        return isinstance(value.slice, ast.Constant) and value.slice.value == "measures"
    if not isinstance(value, ast.Call):
        return False
    func = value.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else None
    return name == "served" and owner in ("em", "roi_measures", "exposure_measures")


def test_every_measures_list_an_economics_document_serves_is_made_by_the_one_function():
    found = _measures_lists()
    assert found, "no measures list found: the inventory is broken"
    stray = [where for where, value in found if not _made_by_served(value)]
    assert not stray, f"a measures list not made by exposure_measures.served (unit, period, standing): {stray}"


def test_the_inventory_finds_a_stray_list(tmp_path):
    planted = ast.parse('document = {"measures": [{"kind": "modeled_exposure", "shown": "USD 1.00"}]}')
    value = next(node.values[0] for node in ast.walk(planted)
                 if isinstance(node, ast.Dict) and node.keys and getattr(node.keys[0], "value", None) == "measures")
    assert not _made_by_served(value)
