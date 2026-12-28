"""After insurance two repairs save what neither saves alone, by hand; two options that cannot be
told apart are both shown, and with measured effects only the measured one is left; with many
options no allowed set beats the answer by more than the answer says it can."""

from __future__ import annotations

from decimal import Decimal

import pytest

from assurance.economics import remediation_service
from assurance.economics.engine import repairs as er
from assurance.economics.models import StatedConfirmation, ToleranceLine
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    deployment,
    people,
    ratio,
)
from tests.test_the_best_repairs_for_a_sum_of_money import (
    answer,
    ask,
    money,
    option,
    priced,
)


@pytest.mark.django_db
def test_after_insurance_two_repairs_save_what_neither_saves_alone(deployment, people):  # noqa: F811
    scenario = priced(deployment, people, policy=True, severity="medium")
    line = ToleranceLine(deployment=deployment, author=people["analyst"], said={
        "chance": "0.5", "amount": "150000", "currency": "USD", "measure": "after_insurance", "why": "the board's line",
        "from": "2026-01-01"})
    line.save()
    StatedConfirmation(deployment=deployment, line=line, confirmer=people["admin"]).save()
    document = ask(_client(people["analyst"]), deployment, [
        option(scenario, "a", "0.6", "10000"), option(scenario, "c", "0.5", "10000", on="repair")], "20000")
    # An event costs 160,000 and the customer keeps the first 100,000. With a it costs 100,000 and with c
    # 130,000: still 100,000 kept. With both it costs 70,000, all of it kept: 30,000 less.
    both = document["sets"]["a+c"]
    events = money(both["expected_loss_a_year"]["now"]["before_insurance"]) / 160_000
    assert abs(money(both["saves_over_the_years"]["before_insurance"]) - 90_000 * events) < 1
    assert abs(money(both["saves_over_the_years"]["after_insurance"]) - 30_000 * events) < 1
    assert abs(money(both["if_the_single_effects_were_added"]["after_insurance"])) < 1
    # A year of two events or more: above 150,000 at 100,000 each (0.594), not above it at 70,000 each
    # until the third (0.323). The line accepts one year in two.
    [now], [then] = document["sets"]["nothing"]["accepted_lines"], both["accepted_lines"]
    assert (now["verdict"], then["verdict"]) == ("over", "under")
    assert abs(Decimal(now["chance_found"]) - Decimal("0.594")) < Decimal("0.02")
    assert abs(Decimal(then["chance_found"]) - Decimal("0.323")) < Decimal("0.02")


@pytest.mark.django_db
def test_two_options_that_cannot_be_told_apart_are_both_shown(deployment, people, monkeypatch):  # noqa: F811
    scenario = priced(deployment, people, severity="medium")
    monkeypatch.setattr(remediation_service, "control_held", lambda *_: (True, [], None))
    guess, seen = option(scenario, "guess", "0", "10000"), option(scenario, "seen", "0", "10000")
    guess["option"]["control_effect"]["magnitude_reduction"] = ratio("0.3", "0.51", "0.7")
    seen["option"]["control_effect"].update(magnitude_reduction=ratio("0.5", source="MYTHOS_OBSERVED"),
                                            observed_by="sha256:" + "0" * 64)
    document = ask(_client(people["analyst"]), deployment, [guess, seen], "10000")
    found = answer(document)
    assert {found["set"], *found["cannot_be_told_apart"]} == {"guess", "seen"}
    often = {key: Decimal(share) for key, share in found["how_sure"]["option_is_in_the_best_set"].items()}
    assert sum(often.values()) == 1 and all(Decimal("0.3") < share < Decimal("0.7") for share in often.values())
    assert found["with_measured_effects_only"]["set"] == "seen"
    assert {one["key"]: one["effect"] for one in document["options"]} == {"guess": "assumed", "seen": "measured"}


def test_with_many_options_nothing_beats_the_answer_by_more_than_it_says():
    n, budget = 13, Decimal(60)
    entries = [{"key": f"o{i}", "needs": ["o0"] if i == 5 else [], "excludes": ["o2"] if i == 7 else []} for i in range(n)]
    costs = [Decimal(9 + i * 7 % 23) for i in range(n)]
    board = er.Board(entries, costs, duties=[1 << 4])

    def left(mask: int) -> float:
        """Two kinds of loss, each option taking its share of what the others leave of one."""
        kinds = [100.0, 60.0]
        for i in er.bits(mask):
            kinds[i % 2] *= 1 - (0.05 + 0.04 * i)
        return sum(kinds)

    seen = board.explore(board.starts(), left, budget)
    found = er.pick([m for m in seen if board.cost(m) <= budget], left, board.cost)
    truly = min(left(m) for m in range(1 << n) if board.allowed(m) and board.cost(m) <= budget)
    gains = [(left(found) - left(found | 1 << i), float(costs[i])) for i in range(n) if not found >> i & 1]
    assert board.allowed(found) and len(seen) < 1 << (n - 3)
    assert left(found) - truly <= er.at_most_better(gains, float(budget)) + 1e-9
    assert left(found) - truly < 0.05 * (160 - truly)
