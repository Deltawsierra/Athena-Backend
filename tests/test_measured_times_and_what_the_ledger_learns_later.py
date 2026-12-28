"""How long it took, as measured, with its count; what an hour less is worth, by hand; and what the
ledger may hold of an incident later fills the two forms, with nothing written where nothing is known."""

from __future__ import annotations

from dataclasses import replace
from datetime import date
from decimal import Decimal

import pytest

from assurance.economics import ready_reports, speeds
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine import speeds as engine
from assurance.economics.engine import together as tg
from assurance.economics.engine.formulas import evaluate
from assurance.economics.engine.loss import LossEvent
from assurance.economics.reading import concerns
from tests.test_costs_that_rise_together import _link, _outage
from tests.test_costs_that_rise_together import _with as linked
from tests.test_economics_known_answers import example_a
from tests.test_economics_portfolio import _client, deployment, people  # noqa: F401
from tests.test_economics_scenario_simulation import p, scenario

pytestmark = pytest.mark.django_db


def test_an_hour_less_is_worth_an_hour_and_an_hour_of_nothing_is_worth_nothing():
    # One outage of 4 hours at 1,000 an hour, and 500 that no hour changes: an hour less is worth 1,000.
    on = example_a().components[0].as_of
    event = LossEvent("ev-outage", "USD", (
        evaluate("lost", "business_interruption", "interruption", 1, {
            "interruption_hours": p("hours", "hours", "4"), "value_per_hour": p("per_hour", "money_per_hour", "1000")}, as_of=on),
        evaluate("help", "incident_response", "lump_sum", 1, {"amount": p("amount", "money", "500")}, as_of=on)))
    found = engine.an_hour_less(scenario(event), seed=1, draws=1000, severe_percentile=Decimal(95))
    assert found["average"] == {"now": "4500.00", "with_an_hour_less": "3500.00", "worth": "1000.00"}
    assert found["bad_year"]["worth"] == "1000.00" and found["figures"] == ["hours"]


def test_lockstep_is_the_worst_the_linking_alone_can_do():
    record = ss.run(linked(_outage(), _link("hardly", "lost_sales", "overtime")), seed=7, draws=10_000).record["together"]
    averages = [Decimal(record[key]["mean"]) for key in ("without_it", "with_it", "in_lockstep")]
    assert max(averages) - min(averages) < Decimal("0.01")  # one event: the very same values, only in another order
    assert Decimal(record["without_it"]["worst_years"]) < Decimal(record["with_it"]["worst_years"]) < Decimal(record["in_lockstep"]["worst_years"])
    assert tg.lockstep(replace(tg.parse({"links": [_link("hardly", "a", "b")]})), lambda a, b: False).blocks[0].root == ((1.0,), (1.0, 0.0))


def _incident(on, found, **more):
    return {"kind": "incident_response", "what": f"an outage of {on}", "happened_on": on, "found_on": found, "state": "final",
            "recovered": "none", "costs": [{"for": "outside help", "currency": "EUR", "exact": "9000",
                                            "source": {"kind": "invoice", "said": "invoice 17"}}], **more}


def test_the_ledger_holds_what_is_known_later_and_the_forms_fill_from_it(deployment, people):  # noqa: F811
    ann, ada = _client(people["analyst"]), _client(people["admin"])
    root = f"/api/assurance/deployments/{deployment.uuid}/economics"

    def enter(body):
        answer = ann.post(f"{root}/losses/", body, format="json")
        assert answer.status_code == 201, answer.json()
        assert ada.post(f"{root}/losses/{answer.json()['uuid']}/confirm/", {}, format="json").status_code == 201

    enter(_incident("2025-03-04", "2025-03-04", classified={"major": True, "by": "the head of operations"}, report_reference="IR-7",
                    cost_by_year=[{"year": "2025", "currency": "EUR", "cost": "6000", "recovered": "0"},
                                  {"year": "2026", "currency": "EUR", "cost": "3000", "recovered": "0"}],
                    times={"began": "2025-03-04T09:00Z", "noticed": "2025-03-04T09:30Z", "stopped": "2025-03-04T10:00Z", "back": "2025-03-04T13:00Z"}))
    enter(_incident("2025-06-01", "2025-06-03", classified={"major": False, "by": "the head of operations"}))
    assert ann.post(f"{root}/losses/", _incident("2025-06-03", "2025-06-01"), format="json").status_code == 400  # found before it happened

    form = ready_reports.eu_costs(deployment, date(2026, 12, 28), first=date(2025, 1, 1), last=date(2025, 12, 31))
    first, second, total = form["sections"][1]["table"]["rows"]
    assert (first[3]["value"], first[5]["value"], first[6]["value"]) == ("yes", "IR-7", "6")  # of this year only, in thousands
    assert second[3]["value"] == "no: strike it out" and second[5]["open"]
    assert "without the 1 classified as not major" in total[6]["note"] and total[6]["note"].endswith(": 6")
    sheet = ready_reports.us_materiality(deployment, date(2026, 12, 28))
    assert dict(sheet["sections"][1]["rows"])["Found on"]["value"] == "2025-06-03"

    def stage(what):
        return next(one for one in ann.get(f"{root}/speeds/").json()["stages"] if one["what"] == what)

    notice = stage("notice")
    # 30 minutes, and two days known only to the day: from 24 to 72 hours. Two times: no share.
    assert notice["count"] == 2 and notice["middle"] is None and notice["longest"] == {"least": "24", "most": "72", "exact": False}
    for hours, how in (("1", "stop_drill"), ("2", "exercise"), ("3", "stop_drill"), ("99", "replica")):
        assert ann.post(f"{root}/speeds/", {"what": "notice", "how": how, "hours": hours, "on": "2026-02-01", "said": "protocol 4"},
                        format="json").status_code == 201
    notice = stage("notice")
    assert notice["count"] == 5 and notice["middle"] == {"least": "2", "most": "2", "exact": True}  # the replica's is in no count
    assert [one["hours"] for one in speeds.document(deployment)["hints_from_a_replica"]] == ["99"]
    assert stage("whole")["shortest"] == {"least": "4", "most": "4", "exact": True}


def test_the_news_writes_no_word_for_a_text_that_is_not_on_record():
    where = {"place": None, "component": "openssl", "version": None, "finding": None}
    hole = {"where": where, "how": "by its CVE number"}
    assert concerns._named_where(hole) == "a list of yours that names no place holds openssl (by its CVE number)"
    assert "None" not in concerns._named_where({**hole, "where": {**where, "component": None}})
