"""Economic Exposure: what abuse costs, in four columns that are never added together
(``docs/economics/spec-v1.md``, section 39).

- money really spent is one amount from the customer's own records: a range, an estimate or a
  benchmark is refused there, and never shown as spent;
- load avoided is counted in its own units: an amount of money, or a price for one blocked
  request, is refused, and no line of it holds money;
- the loss from the model is read from an approved scenario version's own run, equal to what the
  exposure report shows of it, and is never taken from the request;
- what the defence costs is what was paid, what is planned, and the people it held up by mistake;
- nothing is added: the document holds no total, and says for each two columns why;
- a line nobody gave a figure for reads "not known", and a stated zero does not;
- the route is deployment-scoped, no stop, answered ``no-store``, and writes nothing.

Every figure is SYNTHETIC / ILLUSTRATIVE.
"""

from __future__ import annotations

import copy
import json
import uuid
from types import SimpleNamespace

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext
from mythos_core import measures
from mythos_core.persona import lint
from rest_framework.test import APIClient

from assurance.economics import abuse_costs as ac
from assurance.economics import exposure_measures as em
from assurance.economics import exposure_report, report, simulation_service
from assurance.economics.engine.money import MoneyRefused
from assurance.models import Deployment
from safety import degraded, stops
from tests.economics_review import approve_for_receipt
from tests.test_economics_report import stored
from tests.test_economics_scenarios import _entry

User = get_user_model()
PERIOD = {"start": "2026-10-01", "end": "2026-12-31"}
DEPLOYMENT = SimpleNamespace(uuid=uuid.UUID("11111111-2222-4333-8444-555555555555"))


def _body(**columns) -> dict:
    return {"period": dict(PERIOD), **columns}


def _full() -> dict:
    """A request that states every line once."""
    figures = {"money": "1200.50", "count": "48210", "hours": "310.5"}
    return _body(**{
        column: {name: _entry(line.unit.value, figures[line.unit.value]) for name, line in lines.items()}
        for column, lines in ac.LINES.items()
    })


def _made(body) -> dict:
    return ac.document(DEPLOYMENT, ac.parse_request(body))


def _column(document, name) -> dict:
    return next(column for column in document["columns"] if column["column"] == name)


def _line(document, column, name) -> dict:
    return next(line for line in _column(document, column)["lines"] if line["line"] == name)


def _refusal(body) -> str:
    with pytest.raises(MoneyRefused) as refused:
        ac.parse_request(body)
    return refused.value.code


# ------------------------------------------------------------------ four columns, nothing added


def test_the_document_has_the_four_columns_in_order_and_its_own_digest():
    document = _made(_full())
    assert tuple(document) == ac.JSON_FIELDS and document["schema"] == ac.JSON_SCHEMA
    assert [column["column"] for column in document["columns"]] == list(ac.COLUMNS)
    assert [column["title"] for column in document["columns"]] == [
        "Money really spent", "Load avoided", "Loss from the model", "What the defence costs"]
    assert document["digest"] == report.digest_of(document) and _made(_full()) == document


def test_no_figure_of_the_document_is_a_sum_of_others():
    """Every number served is one that was stated: no total, no difference, no ratio."""
    body = _body(
        money_spent={"abusive_use_billed": _entry("money", "100.00"), "response_work": _entry("money", "20.00")},
        load_avoided={"requests_not_served": _entry("count", "3000")},
        defence_cost={"subscriptions": _entry("money", "7.00")},
    )
    document = _made(body)
    shown = {figure["shown"] for column in document["columns"] for line in column["lines"]
             for figure in line.get("figures", [])}
    assert shown == {"USD 100.00", "USD 20.00", "USD 7.00"}
    text = json.dumps({**document, "digest": ""})
    for made_up in ("120.00", "127.00", "107.00", "93.00", "0.04", "0.03"):
        assert made_up not in text
    keys = {key for line in _column(document, ac.LOAD_AVOIDED)["lines"] for key in line}
    assert not {key for key in (*keys, *document) if "total" in key or "saved" in key or "price" in key}


def test_each_two_columns_say_why_they_do_not_add():
    known = {(pair["left"], pair["right"]): pair["do_not_add"] for pair in _made(_full())["beside"]}
    assert len(known) == 6
    # The core's own reason where both hold money; the model is not known here.
    assert known[ac.MONEY_SPENT, ac.DEFENCE_COST] == "kind_mismatch"
    assert known[ac.MONEY_SPENT, ac.LOAD_AVOIDED] == known[ac.LOAD_AVOIDED, ac.DEFENCE_COST] == "not_both_money"
    assert {why for pair, why in known.items() if ac.MODELED_LOSS in pair} == {ac.NOT_KNOWN}


def test_two_amounts_of_one_kind_for_one_period_are_still_refused_a_sum():
    """Response work and a subscription are both the core's expense, on one basis and over the
    same days: the core refuses that sum too, so no two columns ever add."""
    body = _body(money_spent={"response_work": _entry("money", "5.00")},
                 defence_cost={"subscriptions": _entry("money", "7.00")})
    known = {(pair["left"], pair["right"]): pair["do_not_add"] for pair in _made(body)["beside"]}
    assert known[ac.MONEY_SPENT, ac.DEFENCE_COST] == "overlapping_periods"


# ------------------------------------------------------------------ not known


def test_a_line_nobody_gave_a_figure_for_reads_not_known_and_never_zero():
    document = _made(_body())
    assert document["status"] == "AUDIT_INCOMPLETE"
    for column in document["columns"]:
        assert column["known"] is False
        for line in column["lines"]:
            assert line["known"] is False and line["why"].startswith("not known: ")
            assert not {"figures", "as_stated", "standing"} & set(line)
    assert len(document["not_known"]) == sum(len(column["lines"]) for column in document["columns"])


def test_a_zero_somebody_stated_is_a_figure_and_is_not_unknown():
    line = _line(_made(_body(money_spent={"paid_out_to_abuse": _entry("money", "0")})), ac.MONEY_SPENT,
                 "paid_out_to_abuse")
    assert line["known"] is True and [figure["shown"] for figure in line["figures"]] == ["USD 0.00"]


def test_a_figure_past_its_last_fresh_day_says_so():
    document = _made(_body(load_avoided={
        "requests_not_served": _entry("count", "10", fresh_until="2026-11-30"),
        "messages_not_sent": _entry("count", "10", fresh_until="2026-12-31"),
    }))
    assert _line(document, ac.LOAD_AVOIDED, "requests_not_served")["stale"] is True
    assert _line(document, ac.LOAD_AVOIDED, "messages_not_sent")["stale"] is False
    assert len([gap for gap in document["not_known"] if "stale" in gap]) == 1


# ------------------------------------------------------------------ money really spent


@pytest.mark.parametrize("entry", [
    _entry("money", "90", "100", "110"),
    _entry("money", "100", source_type="EXPERT_ESTIMATE"),
    _entry("money", "100", source_type="INDUSTRY_BENCHMARK"),
    _entry("money", "100", source_type="CALCULATED"),
    _entry("money", "100", source_type="UNKNOWN"),
])
def test_a_range_or_an_estimate_is_refused_as_money_spent(entry):
    assert _refusal(_body(money_spent={"abusive_use_billed": entry})) == "not_money_spent"
    # The same entry is what the defence is planned to cost, and says that it is an estimate.
    document = _made(_body(defence_cost={"subscriptions": entry}))
    line = _line(document, ac.DEFENCE_COST, "subscriptions")
    assert {figure["kind"] for figure in line["figures"]} == {measures.PLANNED_EXPENSE}
    assert line["standing"] == em.ESTIMATED


def test_a_stated_amount_is_the_customer_s_word_and_never_reads_measured():
    line = _line(_made(_full()), ac.MONEY_SPENT, "abusive_use_billed")
    (figure,) = line["figures"]
    assert figure["kind"] == measures.CONFIRMED_LOSS and figure["measure"]["basis"] == "reported"
    assert figure["period"] == PERIOD and figure["standing"] == line["standing"] == em.UNKNOWN
    assert line["evidence_ref"] and line["source_type"] == "CUSTOMER_PROVIDED"
    standings = {line["standing"] for column in _made(_full())["columns"] for line in column["lines"]
                 if line["known"]}
    assert em.MEASURED not in standings


def test_nobody_can_say_that_the_service_observed_what_was_spent():
    for column, name in ((ac.MONEY_SPENT, "abusive_use_billed"), (ac.DEFENCE_COST, "subscriptions")):
        entry = _entry("money", "100", source_type="MYTHOS_OBSERVED")
        assert _refusal(_body(**{column: {name: entry}})) == "observed_source_not_observable"


@pytest.mark.parametrize("stated, shown", [("0.125", "0.12"), ("0.135", "0.14"), ("1200.5", "1200.50")])
def test_an_amount_is_shown_at_the_engine_s_rounding_beside_the_amount_as_stated(stated, shown):
    line = _line(_made(_body(money_spent={"response_work": _entry("money", stated)})), ac.MONEY_SPENT,
                 "response_work")
    assert [figure["shown"] for figure in line["figures"]] == [f"USD {shown}"]
    assert line["figures"][0]["measure"]["amount"] == shown and line["as_stated"]["base"] == stated


def test_an_amount_in_a_retired_currency_is_shown_and_says_why_it_is_no_measure():
    document = _made(_body(money_spent={"response_work": _entry("money", "10", currency="DEM")}))
    (figure,) = _line(document, ac.MONEY_SPENT, "response_work")["figures"]
    assert figure["shown"] == "DEM 10.00" and figure["measure"] is None and "currency_retired" in figure["why"]
    assert any("currency_retired" in gap for gap in document["not_known"])


# ------------------------------------------------------------------ load avoided


@pytest.mark.parametrize("name", ac.LINES[ac.LOAD_AVOIDED])
@pytest.mark.parametrize("unit", ["money", "money_per_unit", "money_per_hour"])
def test_load_avoided_takes_no_money_and_no_price_for_a_blocked_request(name, unit):
    assert _refusal(_body(load_avoided={name: _entry(unit, "0.002")})) == "load_is_not_money"


def test_a_currency_or_a_price_beside_a_count_is_refused():
    priced = {**_entry("count", "9"), "currency": "USD"}
    assert _refusal(_body(load_avoided={"requests_not_served": priced})) == "load_is_not_money"
    priced = {**_entry("count", "9"), "price": "0.01"}
    assert _refusal(_body(load_avoided={"requests_not_served": priced})) == "field_unrecognised"


def test_load_avoided_is_served_in_its_own_units_with_no_amount_of_money():
    lines = _column(_made(_full()), ac.LOAD_AVOIDED)["lines"]
    assert {line["unit"] for line in lines} == {"count", "hours"}
    for line in lines:
        assert line["currency"] is None and line["figures"] == [] and line["standing"] == em.UNKNOWN
    ranged = _made(_body(load_avoided={"requests_not_served": _entry("count", "8", "9", "11")}))
    line = _line(ranged, ac.LOAD_AVOIDED, "requests_not_served")
    assert line["standing"] == em.ESTIMATED and line["as_stated"] == {"low": "8", "base": "9", "high": "11"}


def test_people_held_up_by_mistake_are_counted_and_not_priced():
    line = _line(_made(_full()), ac.DEFENCE_COST, "people_held_up_by_mistake")
    assert line["unit"] == "count" and line["figures"] == [] and line["currency"] is None
    entry = _entry("money", "50")
    assert _refusal(_body(defence_cost={"people_held_up_by_mistake": entry})) == "unit_mismatch"


# ------------------------------------------------------------------ the request


def test_the_request_is_read_exactly():
    assert _refusal([]) == "field_malformed"
    assert _refusal({}) == "field_missing"
    assert _refusal(_body(saved={})) == "field_unrecognised"
    assert _refusal(_body(money_spent={"other": _entry("money", "1")})) == "field_unrecognised"
    assert _refusal(_body(modeled_loss={"p50": "9"})) == "modeled_loss_is_not_stated"
    assert _refusal(_body(scenario=7)) == "field_malformed"
    assert _refusal({"period": {"start": "2026-12-31", "end": "2026-10-01"}}) == "date_inversion"
    assert _refusal({"period": {"start": "2026-10-01", "end": "2026-10-32"}}) == "date_malformed"
    late = _entry("money", "1", effective_date="2027-01-01")
    assert _refusal(_body(money_spent={"response_work": late})) == "date_inversion"
    number = {**_entry("money", "1"), "low": 1, "base": 1, "high": 1}
    assert _refusal(_body(money_spent={"response_work": number})) == "not_decimal"
    assert _refusal(_body(load_avoided={"requests_not_served": {**_entry("count", "1"), "unit": ["count"]}})
                    ) == "field_malformed"


def test_what_the_document_says_of_itself_keeps_to_the_words_a_report_may_use():
    said = [*ac.TITLES.values(), *ac.MEANS.values(), *ac.RULES.values(), *ac.REFUSALS.values(), ac.NOBODY_SAID,
            ac.NO_SCENARIO, *(line.means for lines in ac.LINES.values() for line in lines.values())]
    for text in said:
        assert lint.lint(text).ok, (text, lint.lint(text).violations)


# ------------------------------------------------------------------ the loss from the model, and the route


@pytest.fixture
def people(db):
    return {
        "admin": User.objects.create_user(username="ada", password="x", role="admin"),
        "analyst": User.objects.create_user(username="ann", password="x", role="analyst"),
        "owner": User.objects.create_user(username="vic", password="x", role="viewer"),
        "other": User.objects.create_user(username="oto", password="x", role="viewer"),
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="support-assistant", owner=people["owner"])


def _post(user, deployment, body, **kwargs):
    client = APIClient()
    if user is not None:
        client.force_authenticate(user=user)
    return client.post(f"/api/assurance/deployments/{deployment.uuid}/economics/abuse-costs/", body, format="json",
                       **kwargs)


def _version(deployment, author, *, approve):
    scenario = stored(deployment, author)
    simulation_service.simulate_scenario(scenario, seed=7, draws=10_000)
    if approve:
        approve_for_receipt(scenario)
    return scenario


def test_the_loss_from_the_model_is_the_approved_run_s_own_and_is_added_to_nothing(deployment, people):
    scenario = _version(deployment, people["analyst"], approve=True)
    answer = _post(people["analyst"], deployment, {**_full(), "scenario": str(scenario.uuid)})
    assert answer.status_code == 200, answer.content
    document = json.loads(answer.content)
    figures = [figure for line in _column(document, ac.MODELED_LOSS)["lines"] for figure in line["figures"]]
    shown = [(figure["label"], figure["shown"]) for figure in figures]
    reported = [(figure["label"], figure["shown"]) for figure in exposure_report.document(deployment)["measures"]
                if figure["section"] == exposure_report.EXPOSURE_HEADING]
    assert shown == reported and shown
    assert {(figure["kind"], figure["standing"]) for figure in figures} == {
        (measures.MODELED_EXPOSURE, em.ESTIMATED)}
    reasons = {pair["do_not_add"] for pair in document["beside"]
               if ac.MODELED_LOSS in (pair["left"], pair["right"]) and ac.LOAD_AVOIDED not in pair.values()}
    assert reasons == {"modeled_with_booked"}


def test_a_version_nobody_approved_is_not_read_whoever_asks(deployment, people):
    scenario = _version(deployment, people["analyst"], approve=False)
    for user in ("admin", "analyst"):
        answer = _post(people[user], deployment, {**_body(), "scenario": str(scenario.uuid)})
        column = _column(json.loads(answer.content), ac.MODELED_LOSS)
        assert column["known"] is False and "is not approved" in column["lines"][0]["why"]
        assert "figures" not in column["lines"][0]


def test_a_run_whose_rows_do_not_verify_is_not_read(deployment, people, monkeypatch):
    scenario = _version(deployment, people["analyst"], approve=True)
    real = report.build_report

    def broken(run):
        built = copy.deepcopy(real(run))
        built["integrity"] = {**built["integrity"], "verified": False, "failed": ["inputs"]}
        return built

    monkeypatch.setattr(report, "build_report", broken)
    answer = _post(people["admin"], deployment, {**_body(), "scenario": str(scenario.uuid)})
    column = _column(json.loads(answer.content), ac.MODELED_LOSS)
    assert column["known"] is False and "do not verify" in column["lines"][0]["why"]


def test_the_route_writes_nothing_and_is_answered_no_store(deployment, people):
    scenario = _version(deployment, people["analyst"], approve=True)
    with CaptureQueriesContext(connection) as queries:
        answer = _post(people["analyst"], deployment, {**_full(), "scenario": str(scenario.uuid)})
    assert answer.status_code == 200
    assert answer["Cache-Control"] == "no-store" and answer["X-Content-Type-Options"] == "nosniff"
    written = [q["sql"] for q in queries if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]
    assert written == []


def test_a_viewer_a_stranger_and_another_deployment_s_scenario_get_nothing(deployment, people):
    # A viewer is refused on a deployment of their own as on somebody else's.
    for viewer in ("owner", "other"):
        assert _post(people[viewer], deployment, _body()).status_code == 403
    assert _post(None, deployment, _body()).status_code in (401, 403)
    elsewhere = Deployment.objects.create(name="elsewhere", owner=people["other"])
    scenario = stored(elsewhere, people["analyst"])
    for named in (str(scenario.uuid), str(uuid.uuid4())):
        assert _post(people["admin"], deployment, {**_body(), "scenario": named}).status_code == 404
    refused = _post(people["admin"], deployment, {**_body(), "scenario": "the one"})
    assert refused.status_code == 400 and refused.json()["code"] == "field_malformed"


def test_a_refused_figure_is_400_with_its_code_and_a_body_too_large_is_413(deployment, people):
    refused = _post(people["admin"], deployment, _body(load_avoided={"requests_not_served": _entry("money", "1")}))
    assert refused.status_code == 400 and refused.json()["code"] == "load_is_not_money"
    large = _body(money_spent={"response_work": _entry("money", "1", evidence_ref="x" * 70_000)})
    assert _post(people["admin"], deployment, large).status_code == 413


def test_the_route_is_no_stop_and_degrades_as_an_assessment():
    name = "deployment-economics-abuse-costs"
    assert name not in stops.STOP_ROUTES and set(stops.NOT_STOPS[name]) == {"POST"}
    assert degraded.ROUTES[name] == {"POST": degraded.ASSESSMENT}
