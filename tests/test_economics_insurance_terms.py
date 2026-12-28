"""The terms of real policies: a year worked out by hand for each, no cost paid twice, the
drawn years the same as the exact ones, and a set that lists no policies unchanged."""

from __future__ import annotations

import random
from decimal import Decimal, localcontext

import numpy as np
import pytest

from assurance.economics.engine import insurance_draws as idr
from assurance.economics.engine import insurance_terms as it
from assurance.economics.engine import parameter_set as pset
from assurance.economics.engine.money import compute_context
from tests.test_economics_scenarios import _entry

LEGAL, NOTICE, THEFT, DOWN = "legal", "notification", "direct_financial", "business_interruption"


def usd(amount):
    return _entry("money", *[str(amount)] * 3, currency="USD")


def _one(key="cyber", covers=(LEGAL, NOTICE), **terms):
    terms = {k: usd(v) if isinstance(v, int) else v for k, v in terms.items()}
    return {"key": key, **({} if "above" in terms else {"covers": list(covers)}), **terms}


def _share(share, whose="customer"):
    return {"whose": whose, "share": _entry("ratio", *[share] * 3)}


def _hours(hours):
    return _entry("hours", *[str(hours)] * 3)


def _year(policies, *losses, reading=0):
    """What each policy paid in the year and what stayed, by reason; ``losses``: one dict of
    costs by kind for each moment, downtime as ``(amount, hours)``."""
    terms = pset.insurance_policies(policies)
    moments = [[[it.Cost(k, Decimal(v[0]), v[1] and Decimal(v[1])) if isinstance(v, tuple) else it.Cost(k, Decimal(v))
                 for k, v in loss.items()]] for loss in losses]
    paid, kept = {}, {}
    for (done,) in it.settle_year(terms, moments, terms.readings()[reading]):
        for key, amount in done.paid.items():
            paid[key] = paid.get(key, 0) + amount
        for (why, _, _), amount in done.kept.items():
            kept[why] = kept.get(why, 0) + amount
    return paid, {why: amount for why, amount in kept.items() if amount}


R_C_L = ["retention", "shared_cost", "limit"]
CASES = {
    # 1. Three losses of 400, retention 100: 300 each, and the yearly maximum of 700 cuts the third to 100.
    "yearly_maximum": ([_one(retention=100, limit=1000, yearly_limit=700, order=["retention", "limit"])],
                       [{LEGAL: 400}] * 3, {"cyber": 700}, {"retention": 300, "yearly_limit": 200}),
    # The first 500 of the year stay: 400 of the first loss, 100 of the second.
    "yearly_retention": ([_one(yearly_retention=500, limit=1000, order=["yearly_retention", "limit"])],
                         [{LEGAL: 400}] * 3, {"cyber": 700}, {"yearly_retention": 500}),
    # 100 a loss until 250 were borne: 100, 100, 50.
    "yearly_retention_cap": ([_one(retention=100, yearly_retention_cap=250, limit=1000, order=["retention", "limit"])],
                             [{LEGAL: 400}] * 3, {"cyber": 950}, {"retention": 250}),
    # 2. 1100 less 100 is 1000: a fifth stays. The insurer's four fifths say the same.
    "shared_cost": ([_one(retention=100, shared_cost=_share("0.2"), limit=5000, order=R_C_L)],
                    [{LEGAL: 1100}], {"cyber": 800}, {"retention": 100, "shared_cost": 200}),
    "shared_cost_of_the_insurer": ([_one(retention=100, shared_cost=_share("0.8", "insurer"), limit=5000, order=R_C_L)],
                                   [{LEGAL: 1100}], {"cyber": 800}, {"retention": 100, "shared_cost": 200}),
    # 3. The share first: 1100 x 0.8 = 880, less 100. The limit before the share: 500 x 0.8.
    "share_before_retention": ([_one(retention=100, shared_cost=_share("0.2"), limit=5000,
                                     order=["shared_cost", "retention", "limit"])],
                               [{LEGAL: 1100}], {"cyber": 780}, {"retention": 100, "shared_cost": 220}),
    "limit_before_share": ([_one(retention=100, shared_cost=_share("0.2"), limit=500,
                                 order=["retention", "limit", "shared_cost"])],
                           [{LEGAL: 1100}], {"cyber": 400}, {"retention": 100, "limit": 500, "shared_cost": 100}),
    # Defence of 300 beside a limit of 500, and within it.
    "defence_beside_the_limit": ([_one(retention=0, limit=500, order=["retention", "limit"],
                                       defence_cost={"kinds": [LEGAL], "uses_up_the_limit": False})],
                                 [{LEGAL: 300, NOTICE: 700}], {"cyber": 800}, {"limit": 200}),
    "defence_within_the_limit": ([_one(retention=0, limit=500, order=["retention", "limit"],
                                       defence_cost={"kinds": [LEGAL], "uses_up_the_limit": True})],
                                 [{LEGAL: 300, NOTICE: 700}], {"cyber": 500}, {"limit": 500}),
    # 4. The one above begins at 600, then at the first unit once the year of the one below is used up.
    "excess": ([_one(retention=100, limit=500, yearly_limit=800, order=["retention", "limit"]),
                _one("second", above="cyber", limit=900)],
               [{LEGAL: 1000}, {LEGAL: 1000}], {"cyber": 800, "second": 1000}, {"retention": 200}),
    # The lower policy's fifth is not taken above it: it pays 400 once 500 of cost are used, the rest passes whole.
    "excess_over_a_share": ([_one(retention=0, shared_cost=_share("0.2"), limit=400, order=R_C_L),
                             _one("second", above="cyber", limit=900)],
                            [{LEGAL: 1000}], {"cyber": 400, "second": 500}, {"shared_cost": 100}),
    # Side by side, each its own kind; the lost data nobody covers and the recovery one excludes stay.
    "side_by_side": ([_one(retention=100, limit=500, order=["retention", "limit"], excludes=["recovery"]),
                      _one("crime", [THEFT], retention=50, limit=1000, order=["retention", "limit"])],
                     [{LEGAL: 400, THEFT: 250, "data_and_ip": 70, "recovery": 30}],
                     {"cyber": 300, "crime": 200}, {"retention": 150, "not_covered": 70, "excluded": 30}),
    # 5. Ten hours cost 1000, the first four are the customer's; without hours nothing is past the wait.
    "waiting_period": ([_one(covers=[DOWN], retention=100, limit=5000, waiting_period=_hours(4),
                             order=["retention", "limit"])],
                       [{DOWN: (1000, 10)}, {DOWN: (300, 3)}, {DOWN: (200, None)}],
                       {"cyber": 500}, {"waiting_period": 700, "downtime_hours_unknown": 200, "retention": 100}),
    # The spec's own example, by both orders: 150 or 50 paid of 300, the sub-limit 150, the retention 100.
    "sublimit_last": ([_one(retention=100, sublimits={NOTICE: usd(150)}, limit=1000,
                            order=["retention", "sublimits", "limit"])],
                      [{NOTICE: 300}], {"cyber": 150}, {"retention": 100, "sublimit": 50}),
    "sublimit_first": ([_one(retention=100, sublimits={NOTICE: usd(150)}, limit=1000,
                             order=["sublimits", "retention", "limit"])],
                       [{NOTICE: 300}], {"cyber": 50}, {"retention": 100, "sublimit": 150}),
}


@pytest.mark.parametrize("case", CASES)
def test_a_year_worked_out_by_hand(case):
    policies, losses, paid, kept = CASES[case]
    assert _year(policies, *losses) == (paid, kept)


def test_what_is_not_known_is_read_both_ways_and_never_guessed():
    both = [_one(retention=100, shared_cost=_share("0.2"), limit=500, order="not_known")]
    # The limit, the share, the retention: 300. The retention, the share, the limit: 500.
    assert [_year(both, {LEGAL: 1100}, reading=i)[0]["cyber"] for i in (0, 1)] == [300, 500]
    unclear = [_one(retention=0, limit=500, order=["retention", "limit"],
                    unclear_ai_exclusion={"kinds": [LEGAL], "words": "SYNTHETIC: loss arising out of automated decisions"})]
    assert _year(unclear, {LEGAL: 400}) == ({}, {"exclusion_unclear": 400})
    assert _year(unclear, {LEGAL: 400}, reading=1) == ({"cyber": 400}, {})
    order = ["retention", "limit"]
    for code, policies in {
        "insurance_order_missing": [_one(retention=1, limit=2)],
        "insurance_order_unrecognised": [_one(retention=1, limit=2, order=["limit", "shared_cost"])],
        "insurance_share_unowned": [_one(retention=1, limit=2, order=R_C_L, shared_cost={"share": _entry("ratio", *["0.2"] * 3)})],
        "insurance_cover_overlaps": [_one(retention=1, limit=2, order=order), _one("b", [LEGAL], retention=1, limit=2, order=order)],
        "insurance_above_twice": [_one(retention=1, limit=2, order=order), _one("b", above="cyber", limit=2),
                                  _one("c", above="cyber", limit=2)],
        "insurance_above_unknown": [_one("b", above="c", limit=2), _one("c", above="b", limit=2)],
        "insurance_waiting_period_missing": [_one(covers=[DOWN], retention=1, limit=2, order=order)],
        "insurance_limit_missing": [_one(retention=1)],
        "insurance_retention_missing": [_one(limit=2)],
    }.items():
        with pytest.raises(it.InsuranceRefused) as refused:
            pset.insurance_policies(policies)
        assert refused.value.code == code


def test_no_cost_is_paid_twice_and_the_draws_are_the_exact_figures():
    """A tower of three beside a crime policy, with every term, over 200 random years: each
    unit of cost goes to one place, and the arrays give what the exact arithmetic gives."""
    policies = [
        _one(covers=[LEGAL, NOTICE, DOWN], retention=40, yearly_retention=60, yearly_retention_cap=90,
             shared_cost=_share("0.15"), sublimits={NOTICE: usd(70)}, limit=120, yearly_limit=300,
             waiting_period=_hours(3), order="not_known", defence_cost={"kinds": [LEGAL], "uses_up_the_limit": "not_known"}),
        _one("second", above="cyber", limit=80, yearly_limit=150, excludes=[DOWN]),
        _one("third", above="second", limit=500, shared_cost=_share("0.9", "insurer"), order=["shared_cost", "limit"]),
        _one("crime", [THEFT], retention=10, limit=90, order=["retention", "limit"]),
    ]
    terms, rnd = pset.insurance_policies(policies), random.Random(7)
    counts = np.array([rnd.randrange(0, 7) for _ in range(200)], dtype=np.int64)
    kinds = (LEGAL, NOTICE, DOWN, THEFT, "recovery")
    drawn = [[(rnd.randrange(0, 400), rnd.randrange(1, 12)) for _ in kinds] for _ in range(int(counts.sum()))]
    amounts = np.array([[a for a, _ in one] for one in drawn], dtype=np.float64)
    loss = idr.Loss(amounts.sum(axis=1), tuple(
        (kind, amounts[:, i], np.array([one[i][1] for one in drawn], dtype=np.float64) if kind == DOWN else None)
        for i, kind in enumerate(kinds)))
    figures = {role: float(getattr(f.base, "amount", f.base)) for role, f in terms.figures()}
    outcome = idr.apply(terms, figures, counts, [loss], lambda stage: None)
    counted, at = outcome.readings[0], 0
    for year, count in enumerate(counts):
        moments = [[[it.Cost(k, Decimal(a), Decimal(h) if k == DOWN else None) for k, (a, h) in zip(kinds, one, strict=True)]]
                   for one in drawn[at:at + count]]
        paid = dict.fromkeys(outcome.paid, Decimal(0))
        with localcontext(compute_context()):
            for (done,), costs, recovery in zip(it.settle_year(terms, moments, counted), moments,
                                                outcome.recoveries[0][at:at + count], strict=True):
                gross = sum(cost.amount for cost in costs[0])
                assert abs(sum(done.paid.values()) + sum(done.kept.values()) - gross) < Decimal("1e-40")
                assert all(amount >= 0 for amount in done.paid.values()) and sum(done.paid.values()) <= gross
                assert float(sum(done.paid.values())) == pytest.approx(recovery, rel=1e-12, abs=1e-9)
                for key, amount in done.paid.items():
                    paid[key] += amount
        for key, amount in paid.items():
            assert float(amount) == pytest.approx(outcome.paid[key][year], rel=1e-12, abs=1e-9)
        assert paid["cyber"] <= 300 + (400 * count if counted.policies["cyber"].outside else 0) and paid["second"] <= 150
        at += count
    totals = {"counted": sum(v.sum() for v in outcome.paid.values()), **{k: v.sum() for k, v in outcome.otherwise.items()}}
    assert min(totals, key=totals.get) == "counted"  # the figure is never on the side that keeps less
