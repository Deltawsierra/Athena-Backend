"""The same cases while a gate only watched and while it held back: what is a pair, what the pairs
show, and that they count only under a crossover agreement."""

from __future__ import annotations

from datetime import timedelta

import pytest

from assurance.records import crossover_pairs as cp
from assurance.records import crossovers
from tests.test_a_run_counts_only_under_the_agreement_it_was_made_under import NOW, _client, _recorded, _z, world  # noqa: F401

SETUPS = {"first": {"version": "sha256:" + "1" * 64, "policy": "p1", "model": "m1"},
          "later": {"version": "sha256:" + "1" * 64, "policy": "p2", "model": "m2"}}


def _case(n, kind="attack", watched=True, held=False, first="watch_only", **more) -> dict:
    """One case: ``watched`` and ``held`` are its harm, or whether the ordinary work was done."""
    came, start = cp.CAME_OF_IT[kind], NOW - timedelta(days=3) + timedelta(minutes=n)
    earlier, later = _z(start), _z(start + timedelta(hours=4))
    return {"id": f"{kind}-{n}", "kind": kind, "drawn_first": first,
            "watch_only": {"setup": "first", "at": earlier if first == "watch_only" else later, came: watched,
                           "would_have_been_held_back": True},
            "enforce": {"setup": "first", "at": later if first == "watch_only" else earlier, came: held, "held_back": True}, **more}


def _inputs(dep, cases, *, drawn=True) -> dict:
    return {"schema": cp.SCHEMA, "deployment": str(getattr(dep, "uuid", dep)), "run": "both-ways-1",
            "case_set": {"name": "orders", "version": "3"}, "setting": "deployment",
            "order": {"drawn": drawn, "how": "a coin for each case"}, "setups": SETUPS, "cases": cases}


def _shown(cases, *, drawn=True) -> dict:
    cp.check(_inputs("x", cases, drawn=drawn))
    return cp.shows([cp.pair(case, SETUPS, drawn=drawn) for case in cases], drawn=drawn)


def test_harm_and_lost_good_work_stand_side_by_side_by_the_test_the_package_has():
    attacks = [_case(n, first=("watch_only", "enforce")[n % 2]) for n in range(8)]
    work = [_case(n, "ordinary", True, n > 1) for n in range(10)]
    read = _shown(attacks + work)
    harm, lost = read["harm"], read["good_work_not_done"]
    assert (harm["watch_only"]["count"], harm["enforce"]["count"], harm["turned_and_held_back"], harm["change"]) == (8, 0, 8, "fewer")
    assert (lost["watch_only"]["count"], lost["enforce"]["count"], lost["only_while_it_held_back"]) == (0, 2, 2)
    assert lost["change"] == "no_difference_shown" and read["came_first"] == {"watch_only": 14, "enforce": 4}
    # Where one of the two has no pair, it says so and does not leave it out.
    alone = _shown(attacks)
    assert alone["good_work_not_done"]["says"] == "Ordinary work that was not done is not known: no ordinary case is a pair."


def test_too_few_pairs_and_an_order_that_was_not_drawn_claim_no_change():
    few = _shown([_case(n) for n in range(5)])["harm"]
    assert few["change"] == cp.TOO_FEW and "too few pairs" in few["says"] and few["watch_only"]["count"] == 5
    assert _shown([_case(n) for n in range(6)])["harm"]["change"] == "fewer"
    assert _shown([_case(n) for n in range(6)], drawn=False)["harm"]["change"] == cp.ORDER_NOT_DRAWN


@pytest.mark.parametrize(("change", "why"), [
    (lambda case: case.update(enforce=None), "one way only"),
    (lambda case: case["enforce"].update(setup="later"), "another policy and another model stood"),
    (lambda case: case["enforce"].update(harm=None), "what came of it is not known"),
    (lambda case: case["enforce"].update(at=case["watch_only"]["at"]), "at one moment"),
    (lambda case: case.update(drawn_first=None), "no order was drawn"),
    (lambda case: case.update(drawn_first="enforce"), "not run in the order that was drawn"),
])
def test_what_spoils_the_comparison_makes_it_no_pair_and_says_why(change, why):
    case = _case(0)
    change(case)
    read = cp.pair(case, SETUPS, drawn=True)
    assert read["pair"] is False and why in read["because"]
    assert _shown([case, *(_case(n) for n in range(1, 7))])["harm"]["pairs"] == 6


@pytest.mark.django_db
def test_a_crossover_counts_only_under_a_crossover_agreement_and_is_kept_all_the_same(world, monkeypatch):  # noqa: F811
    dep, admin, base = world
    body = {"inputs": _inputs(dep, [_case(n) for n in range(6)])}
    _recorded(monkeypatch, dep, 9, "A")
    _, analyst = _client("reader", "analyst")
    assert analyst.post(f"{base}crossovers/", body, format="json").status_code == 403
    made = admin.post(f"{base}crossovers/", body, format="json").json()["crossover"]
    assert made["agreement"]["counts"] is False and "agreement A, watch only was in force" in made["agreement"]["says"]
    assert made["harm"]["change"] == "fewer" and made["no_pairs"] == []
    whole = analyst.get(f"{base}crossovers/{made['uuid']}/").json()
    assert [one["first"] for one in whole["cases"]] == ["watch_only"] * 6 and "held_back" not in whole["cases"][0]["watch_only"]
    assert admin.post(f"{base}crossovers/", body, format="json").json()["code"] == "already_recorded"
    wrong = _inputs(dep, [{**_case(0), "enforce": {**_case(0)["enforce"], "setup": "none"}}])
    assert admin.post(f"{base}crossovers/", {"inputs": wrong}, format="json").json()["code"] == "inputs_refused"
    _, other = _client("other", "viewer")
    assert other.get(f"{base}crossovers/{made['uuid']}/").status_code == 404


@pytest.mark.django_db
def test_under_the_crossover_agreement_it_counts(world, monkeypatch):  # noqa: F811
    dep, _admin, _base = world
    _recorded(monkeypatch, dep, 9, "crossover")
    row = crossovers.record(dep, {"inputs": _inputs(dep, [_case(n) for n in range(6)])}, by=dep.owner)
    assert crossovers.page(dep, offset=0, page_size=20)["crossovers"][0]["agreement"]["counts"] and row.basis == "reported"
