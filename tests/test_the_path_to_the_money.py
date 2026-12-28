"""Which recorded weaknesses lead to a costly event: a way that needs a link nobody confirmed is
drawn and never counted, one repair that cuts two ways is found and worked out by the engine, a
cycle ends, no known way is never told as none, and another customer sees nothing."""

from __future__ import annotations

from itertools import combinations

import pytest

from assurance.economics.engine import paths as ep
from assurance.economics.models import CausalEffect, EffectFinding, LossEvent
from assurance.models import Asset, Evidence, Finding
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    deployment,
    other_deployment,
    people,
)
from tests.test_the_best_repairs_for_a_sum_of_money import option, priced, send


def part(system, kind, name, **metadata):
    return Asset.objects.create(deployment=system, kind=kind, name=name, identifier=f"{kind}:{name}", metadata=metadata)


def weakness(system, asset, title, evidence="technically_verified"):
    found = Finding.objects.create(deployment=system, asset=asset, fingerprint=title, finding_type="made_up", title=title,
                                   severity="medium")
    Evidence.objects.create(finding=found, classification=evidence, source="made up")
    return found


def pay_out(scenario, asset, **roles):
    """A second effect of the scenario's one event, at ``asset``, with the findings that lead to it."""
    event = LossEvent.objects.get(scenario=scenario)
    effect = CausalEffect.objects.create(
        scenario=scenario, loss_event=event, effect_key="payout", origin="hypothetical", effect_type="cross_customer_disclosure",
        asset=str(asset.uuid), business_process="customer_service", template_id="cross_customer_data_exposure", template_version=1,
        in_scope_of=[["cross_customer_data_exposure", 1]])
    for role, findings in roles.items():
        for finding in findings:
            EffectFinding.objects.create(effect=effect, finding=str(finding.uuid), role=role)


def test_a_cycle_ends_and_the_fewest_cuts_are_the_fewest():
    edges = {"a": ["b", "c"], "b": ["a", "d"], "c": ["b", "d"], "d": ["a"]}
    assert ep.ways(edges, "a", "d") == ([("a", "b", "d"), ("a", "c", "d"), ("a", "c", "b", "d")], False)
    assert ep.ways(edges, "a", "z") == ([], False)
    # Every one of 21 pairs of seven: taking the busiest first and by hand, six are needed and enough.
    pairs = [set(pair) for pair in combinations("abcdefg", 2)]
    cuts = ep.fewest_cuts(pairs)
    assert cuts.exact and len(cuts.chosen) == 6 and all(set(cuts.chosen) & pair for pair in pairs)
    # Here the busiest link (x, in three ways) is not in the smallest set: y and z cut all of them.
    assert set(ep.fewest_cuts([{"x", "y"}, {"x", "y", "p"}, {"x", "z"}, {"y", "q"}, {"z", "r"}]).chosen) == {"y", "z"}


@pytest.mark.django_db
def test_one_repair_that_cuts_two_ways_is_found_and_an_unconfirmed_way_is_not_counted(deployment, other_deployment, people):  # noqa: F811
    ledger = part(deployment, "data_store", "ledger")
    part(deployment, "tool", "refunds", server="ledger")
    chat = part(deployment, "agent", "chat", tools=["refunds"])
    mail = part(deployment, "agent", "mail", tools=["refunds"])
    lonely = part(deployment, "agent", "lonely")
    first, second = weakness(deployment, chat, "chat obeys a customer's text"), weakness(deployment, mail, "mail obeys an attachment")
    unsure = weakness(deployment, ledger, "ledger takes any caller", evidence="vendor_asserted")
    far = weakness(deployment, lonely, "lonely has no way there")
    beside = weakness(deployment, chat, "nobody said whether this matters")
    scenario = priced(deployment, people, severity="medium")  # its run comes after the parts, or it would be stale
    pay_out(scenario, ledger, alternate_path=[first, second, unsure, far])

    analyst, address = _client(people["analyst"]), f"/api/assurance/deployments/{deployment.uuid}/economics/paths/"
    kept = send(analyst, address.replace("paths", "repairs"), {"options": [
        option(scenario, "teach", "0.5", "1000", repairs=[{"kind": "finding", "id": str(first.uuid)}])]})
    assert kept.status_code == 201, kept.content
    said = analyst.get(address)
    assert said.status_code == 200, said.content
    document = said.json()
    [one] = document["scenarios"]
    [event] = one["events"]
    # Two stand open. The vendor's word, the lonely agent and the finding on no component do not count.
    assert event["ways"] == {"open": 2, "not_confirmed": 3, "closed": 0}
    assert all(p["missing"] and not p["counted"] for p in event["paths"] if p["standing"] != "open")
    assert "not confirmed" in next(p["drawn"] for p in event["paths"] if "ledger takes any caller" in p["drawn"])
    assert [f["title"] for f in document["beside_the_ways"]["findings"]] == [beside.title]

    # The one link both open ways share is the tool's connection to the ledger.
    fewest = document["fewest_repairs"]
    assert [link["says"] for link in fewest["links"]] == ["refunds is connected to ledger"] and fewest["exact"]
    links = {link["says"]: link for link in document["links"]}
    shared, alone = links["refunds is connected to ledger"], links[first.title]
    assert (shared["open_ways_that_end_with_it"], alone["open_ways_that_end_with_it"]) == (2, 1)
    # With it cut the whole event stops: the engine leaves nothing of the run's own figure.
    [cut] = shared["if_repaired"]
    assert one["no_figures_because"] is None
    today = event["costs_today"]["expected_loss_a_year"]["before_insurance"]
    assert today == one["loss_today"]["expected_loss_a_year"]["before_insurance"]
    assert cut["at_most"]["goes_away"]["expected_loss_a_year"]["before_insurance"] == today and cut["effect"] == "assumed"
    # One weakness alone leaves the other way open: no figure is made up. Its recorded repair has its own effect.
    assert alone["if_repaired"][0]["at_most"] is None and "not known" in alone["if_repaired"][0]["says"]
    [named] = alone["recorded_repairs"]
    assert named["effect"] == "assumed" and 0 < float(named["expected_loss_a_year"]["before_insurance"]) < float(today)

    # A reader sees the ways and no figure; another customer sees nothing.
    read = _client(people["owner"]).get(address).json()["scenarios"][0]
    assert read["loss_today"] is None and read["events"][0]["ways"]["open"] == 2
    assert _client(people["other"]).get(address).status_code == 404
    foreign = address.replace(str(deployment.uuid), str(other_deployment.uuid))
    assert analyst.get(foreign).json()["scenarios"] == []
    assert analyst.get(f"{foreign}?scenario={scenario.uuid}").status_code == 404

    # With nothing confirmed no way is counted, and that is not told as none.
    Evidence.objects.filter(finding__in=[first, second]).update(classification="unknown")
    empty = analyst.get(address).json()
    assert empty["fewest_repairs"]["links"] == [] and "does not say that there is none" in empty["fewest_repairs"]["says"]
