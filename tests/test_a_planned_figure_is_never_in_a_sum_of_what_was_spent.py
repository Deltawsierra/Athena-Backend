"""What is planned to be spent on an incident stands beside what was spent, and is in no sum of
it: not in the ledger's, not in a report's. The difference is over the entries where both are
known, and the core itself refuses to add the two kinds. SYNTHETIC."""

import json

import pytest
from mythos_core import measures

from assurance.economics import ready_reports
from django.utils import timezone
from tests.test_a_real_loss_is_summed_only_when_confirmed_and_final import INVOICE, _loss, world  # noqa: F401

pytestmark = pytest.mark.django_db
BUDGET = {"kind": "budget", "said": "the budget of the response"}


def _plan(exact, currency="EUR", source=BUDGET):
    return [{"for": "outside help", "currency": currency, "exact": exact, "source": source}]


def test_planned_and_spent_stand_beside_each_other_and_are_never_added(world):  # noqa: F811
    ann, ben, system, url = world

    def enter(**more):
        made = ann.post(url, _loss(**more), format="json")
        assert made.status_code == 201, made.json()
        ben.post(f"{url}{made.json()['uuid']}/confirm/", {}, format="json")
        return made.json()

    assert enter(planned=_plan("1000"))["planned_is"] == measures.PLANNED_EXPENSE
    enter(planned=_plan("700"), state="open")
    refused = ann.post(url, _loss(planned=_plan("5", source=INVOICE)), format="json")
    assert refused.status_code == 400, "an invoice shows what was billed, not a plan"

    held = ann.get(url).json()
    (spent,), (planned,) = held["sums"], held["planned"]
    assert spent["cost"] == {"least": "1200.50", "most": "1200.50", "exact": True}
    assert planned["planned"]["least"] == "1700.00" and planned["entries"] == 2
    both = planned["both_known"]
    assert (both["entries"], both["planned"]["least"], both["spent"]["least"], both["difference"]["least"]) == (
        1, "1000.00", "1200.50", "200.50")
    assert "for 1 of 2 entries" in planned["not_known"]

    text = json.dumps(ready_reports.insurer(system, timezone.now().date()), default=str)
    assert "Planned, and what was spent beside it" in text and "EUR 1,700.00" in text
    assert "2,200.50" not in text and "2,900.50" not in text
    day = timezone.now().date()
    form = json.dumps(ready_reports.eu_costs(system, day, first=day.replace(year=2026, month=1, day=1),
                                             last=day.replace(year=2026, month=12, day=31)), default=str)
    assert "For 2 of 2 the ledger also holds what is planned" in form and "1.7" not in form
