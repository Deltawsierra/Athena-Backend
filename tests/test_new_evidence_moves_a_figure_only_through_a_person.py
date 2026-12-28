"""What new evidence says about a figure in force: hand cases of the arithmetic, and that no piece
of evidence counts twice, that a test never says how often somebody tries, and that nothing changes
until a person takes it."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest

from assurance.economics import learning
from assurance.economics.engine import distributions as dist
from assurance.economics.engine import learning as el
from assurance.economics.models import FinancialParameter, LearningDecision
from tests.test_economics_portfolio import (  # noqa: F401
    _client,
    _parameter,
    deployment,
    made,
    other_deployment,
    people,
)

pytestmark = pytest.mark.django_db
YEAR = Decimal(365)


def test_the_two_together_by_hand():
    # A statement that counts like 3 years with 6 incidents (2 a year), and 1 incident in one year.
    found = el.often(el.Weight(6, 3), 1, YEAR)
    assert found["together"]["base"] == "1.75"  # (6 + 1) / (3 + 1)
    assert found["weight"]["years"] == "3" and found["weight"]["share_of_the_statement"] == "0.75"
    assert found["weight"]["says"].startswith("Your estimate counts like 3 years of watching in which about 6 came.")
    assert found["alone"]["seen_a_year"] == "1" and found["contradiction"] is None
    # The count of next year whose rate is that Gamma(7, 1/4): mean 1.75.
    params = found["together"]["distribution"]["params"]
    assert dist.NegativeBinomial(float(params["size"]), float(params["probability"])).mean == pytest.approx(1.75)

    # None in a month: a forecast of nought of (3 / (3 + 30/365)) ** 6 = 0.849. It says little, and moves little.
    quiet = el.often(el.Weight(6, 3), 0, Decimal(30))
    assert "says little" in quiet["little"] and "about 85 times in 100" in quiet["little"]
    assert Decimal(quiet["together"]["base"]) == Decimal("1.947")  # 6 / (3 + 30/365)

    # 0.2 a year stated, 5 in one year seen: 1 - (sum of the first five terms) is far below 1 in 40.
    against = el.often(el.Weight(2, 10), 5, YEAR)
    assert against["contradiction"]["side"] == "higher" and "contradict" in against["contradiction"]["says"]

    # 2 of 20 stated, 3 of 10 seen: (2 + 3) / (20 + 10). Chance of 3 or more: beta-binomial, by hand 0.0913.
    share = el.through(el.Weight(2, 18), 3, 10)
    assert share["together"]["base"] == "0.1667" and share["weight"]["tries"] == "20" and share["contradiction"] is None
    assert el.through(el.Weight(2, 18), 9, 10)["contradiction"]["side"] == "higher"


def test_the_weight_comes_from_the_range_and_an_exact_number_has_none():
    held = dist.Gamma(4, 0.5)  # mean 2: eight halves of a year, so 2 years of watching
    low, high = (Decimal(str(held.ppf(q))) for q in (0.05, 0.95))
    weight = el.rate_weight(low, Decimal(2), high)
    assert weight.first == pytest.approx(4, rel=0.01) and weight.second == pytest.approx(2, rel=0.01)
    narrow = el.rate_weight(Decimal("1.9"), Decimal(2), Decimal("2.1"))
    assert narrow.second > 100  # a claim to know much weighs like it
    assert el.rate_weight(Decimal(2), Decimal(2), Decimal(2)) is None
    assert el.often(None, 3, YEAR)["together"] is None


RATE = {"id": "negative_binomial", "version": 1, "params": {"size": "6", "probability": "0.75"}}  # Gamma(6, 1/3)


def _version(deployment, author, *, entry=None, supersedes=None):  # noqa: F811
    scenario = made(deployment, author, frequency=False, supersedes=supersedes)
    if entry is None:
        _parameter(scenario, "frequency", "count", "0.87", "2", "3.5", source="EXPERT_ESTIMATE", distribution=RATE)
        FinancialParameter._base_manager.filter(scenario=scenario, name="frequency").update(effective_date=date(2025, 1, 1))
    else:
        FinancialParameter.objects.create(scenario=scenario, name="frequency", currency="",
                                          **{**entry, "effective_date": date.fromisoformat(entry["effective_date"])})
    return scenario


def _loss(on, **more):
    return {"kind": "incident_response", "what": "a wrong payment went out", "happened_on": on, "state": "final", "recovered": "none",
            "costs": [{"for": "outside help", "currency": "USD", "exact": "1200",
                       "source": {"kind": "invoice", "said": "invoice 17"}}], **more}


def test_nothing_counts_twice_and_nothing_changes_by_itself(deployment, other_deployment, people):  # noqa: F811
    ann, ada = _client(people["analyst"]), _client(people["admin"])
    scenario = _version(deployment, people["analyst"])
    root = f"/api/assurance/deployments/{deployment.uuid}/economics"

    def enter(on, confirm=True, **more):
        answer = ann.post(f"{root}/losses/", {"scenario": str(scenario.uuid), **_loss(on, **more)}, format="json")
        assert answer.status_code == 201, answer.json()
        if confirm:
            assert ada.post(f"{root}/losses/{answer.json()['uuid']}/confirm/", {}, format="json").status_code == 201
        return answer.json()["uuid"]

    enter("2024-06-01")  # before the figure was stated: the estimate knew it
    first = enter("2025-03-01")
    enter("2025-04-01", confirm=False)
    enter("2025-05-01", corrects=first)  # the same incident, corrected: one piece still
    page = f"{root}/scenarios/{scenario.uuid}/learning/"
    asked = {"from": "2024-01-01", "to": "2025-12-31", "because": "the ledger was closed for the year"}
    read = ann.get(page, asked)
    assert read.status_code == 200, read.json()
    (one,) = [p for p in read.json()["proposals"] if p["figure"] == "frequency"]
    assert [piece["ref"] for piece in one["pieces"]] == [first] and one["window"]["from"] == "2025-01-02"
    assert one["pieces"][0]["went_into"] == "frequency" and one["evidence_alone"]["count"] == 1
    assert {left["entries"] for left in one["left_out"]} == {1} and "None" not in str(one["says_first"] + one["notes"])
    assert one["together"]["base"] == "1.751"  # 7 / (3 + 364/365)
    assert one["stated"]["base"] == "2"

    body = {"figure": "frequency", "decision": "taken", "because": "a quiet year", "digest": one["digest"], "from": asked["from"],
            "to": asked["to"], "watched_because": asked["because"]}
    assert ann.post(page, {**body, "digest": "sha256:0"}, format="json").json()["code"] == "learning_differs"
    taken = ann.post(page, body, format="json")
    assert taken.status_code == 201, taken.json()
    entry = taken.json()["entry_for_a_new_version"]
    assert entry["evidence_ref"] == f"learning:{taken.json()['uuid']}" and entry["effective_date"] == "2025-12-31"
    assert FinancialParameter.objects.get(scenario=scenario, name="frequency").base == "2"  # nothing changed by itself

    newer = _version(deployment, people["analyst"], entry=entry, supersedes=scenario)
    assert ann.get(page).status_code == 409
    late = enter("2026-02-01")
    again = learning.proposals(newer, {"from": "2024-01-01", "to": "2026-06-30", "earlier_because": "I want it twice"}, date(2026, 12, 28))[0]
    assert [piece["ref"] for piece in again["pieces"]] == [late]  # the first is in the figure already, and its days with it
    assert again["window"]["from"] == "2026-01-01" and again["taken_from"]["on_record"]

    theirs = _client(people["other"]).get(page)
    assert theirs.status_code == 404 and LearningDecision.objects.count() == 1


def test_a_test_is_never_an_attempt_somebody_made(monkeypatch):
    from types import SimpleNamespace as N

    row = N(pk=1, uuid="u-1", inputs={}, supersedes=None, window_start=None, window_end=None, recorded_at=None)
    held = N(rows={"u-1": row}, _why_not=lambda row: None, is_test=lambda row: True, total=lambda rows: (0, 0, 0))
    monkeypatch.setattr(learning.records, "_Runs", lambda *a: held)
    item = {"family": "f", "unit": "action", "version": {}, "attempts": {"sources": []}, "succeeds": {"sources": []}}
    found = learning._runs(N(deployment=None), item, "attempts", "attempts:ev")
    assert found["pieces"] == [] and "never says how often somebody tries" in found["left_out"][0]["why"]
