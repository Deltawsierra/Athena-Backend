"""What the news from outside means for one deployment: a hole, an outage, an incident, a change of
insurance and a duty are each listed for a recorded reason, the newest first; a name that only looks
alike is no link; what has none is counted; and another customer's records never appear. Every
name, incident and address is invented."""

from __future__ import annotations

import json
import re
from datetime import date, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone

from assurance.economics import simulation_service, validity_service
from assurance.economics.reading import desk, exploited, outages, rounds
from assurance.economics.reading import sources as listing
from assurance.models import Asset, Deployment, Provider
from tests.economics_review import approve_for_receipt
from tests.test_a_new_duty_says_whether_it_may_concern_you import _says
from tests.test_a_published_change_becomes_a_question_before_the_policy_renews import (
    _entry,
    world,
)
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    deployment,
    people,
)
from tests.test_economics_report import stored
from tests.test_exploited_holes_reach_the_loss_figures_as_evidence import (
    FIXTURES,
    READ_ONLY,
    _own,
)
from tests.test_incidents_of_others_are_collected_with_their_standing import (
    _facts,
    _report,
)

pytestmark = pytest.mark.django_db
API = "/api/assurance/"


def _read_both(monkeypatch, settings, admin):
    """One round over a made-up catalogue of holes and a made-up provider's status page."""
    settings.ECONOMICS_LIVE_FEEDS_ENABLED = True
    common = {"holds": "made up", "lane": READ_ONLY, "changes": "daily"}
    both = listing.listed(
        listing.OutsideSource(key="example-exploited", name="Holes", address="https://holes.example.org/k.json",
                              publisher="made up", form=exploited.FORM, **common),
        listing.OutsideSource(key="example-status", name="Example AI", address="https://status.example.org/api/v2/incidents.json",
                              publisher="Example AI", form=outages.STATUSPAGE, providers=("Example AI",), **common))
    monkeypatch.setattr(listing, "SOURCES", both)
    for source in both:
        desk.record_review(admin, source.key, {"state": "reviewed_allowed", "words": "made up", "extract_limit": 200, "reason": "a test"})
        desk.record_switch(admin, source.key, {"on": True, "reason": "a test"})
    answers = {"example-exploited": "exploited.json", "example-status": "statuspage.json"}
    by_host = {"holes.example.org": "example-exploited", "status.example.org": "example-status"}

    def send(request, key):
        host = next(host for host in by_host if host in request.url)
        page = (FIXTURES / answers[by_host[host]]).read_bytes()
        # The status page was written on 1 December 2026. Its days move with the calendar, or its trouble grows too old to list.
        later = timezone.now().date() - timedelta(days=3) - date(2026, 12, 1)
        return page if "status" not in host else re.sub(
            rb"\d{4}-\d\d-\d\d(?=T)", lambda day: (date.fromisoformat(day[0].decode()) + later).isoformat().encode(), page)

    assert rounds.run(type("Recorded", (), {"send": staticmethod(send)})()) is not None


def test_only_what_has_a_recorded_link_is_listed_and_the_rest_is_counted(monkeypatch, settings, deployment, people):  # noqa: F811
    boss = get_user_model().objects.create_user(username="news-admin", password="x", role="admin")
    admin, analyst = _client(boss), _client(people["analyst"])
    root, today = f"{API}deployments/{deployment.uuid}/economics/", timezone.now().date()

    def post(client, address, body, status=201):
        answer = client.post(address, body, format="json")
        assert answer.status_code == status, answer.content
        return json.loads(answer.content)

    def page(days=730, of=deployment):
        answer = analyst.get(f"{API}deployments/{of.uuid}/economics/concerns/", {"days": days})
        assert answer.status_code == 200, answer.content
        return answer.json()

    def entry(*args, **other):
        # Five days old whenever this runs: with a day of its own it would leave the 730 days the page looks back.
        return _entry(*args, published={"on": (today - timedelta(days=5)).isoformat()}, **other)

    # The news: two incidents of one name each, one in the industry, one of nobody; a duty; a change.
    def incident(name, days_ago, **facts):
        on = (today - timedelta(days=days_ago)).isoformat()
        post(admin, f"{API}economics/incidents/", _report(published=on, states=_facts(name, **{"industry": "energy", **facts}), extract=""))

    incident("Example Payroll GmbH", 3)
    incident("Example Payrol", 4)
    incident("Some Other Bank", 5, kind="wrong_output", industry="banking", country="DE")
    incident("Example Parcel Company", 400)
    post(admin, f"{API}economics/watches/", entry("Losses from generative AI are left out", "not_known"))
    post(admin, f"{API}economics/watches/", entry("Crime only", "not_known", kinds=("crime",)))
    post(admin, f"{API}economics/watches/", {**entry("x", "not_known"), "about": "duty", "says": _says({"on": today.isoformat()})})
    before = page()
    assert before["concerns"] == [] and before["without_a_link"]["count"] == 7
    assert before["without_a_link"]["says"] == "7 more, no link found" and "does not say" in before["without_a_link"]["means"]
    assert "the industry of this deployment is not recorded" in before["a_link_could_come_from"]

    # What this customer's own records say.
    world(deployment, analyst)
    _own(deployment)
    _read_both(monkeypatch, settings, boss)
    provider = Provider.objects.create(name="example ai", kind=Provider.Kind.MODEL_PROVIDER)
    Asset.objects.create(deployment=deployment, name="model", kind=Asset.Kind.MODEL, provider=provider)
    post(admin, f"{API}deployments/{deployment.uuid}/supplier-sheets/", {
        "key": "pay", "supplier": "Example Payroll", "copies": [{"id": "pay", "what": "Pay slips", "fields": ["name"]}]})
    post(analyst, f"{root}about/", {"industry": "banking", "countries": ["DE"], "systems": "not_known"})
    post(analyst, f"{root}insurance-check/", {
        "parameter_set": "pack_set", "policy": "cyber", "kind": "cyber", "renews_on": (today + timedelta(days=60)).isoformat(),
        "passages": []})
    assert not any(one["what"] == "incident" and "Payroll" in one["title"] for one in page()["concerns"]), "no guess by likeness"
    names = post(analyst, f"{root}other-names/", {"names": [
        {"of": "example  PAYROLL", "also": ["Example Payroll GmbH"]}, {"of": "Nobody Ltd", "also": ["Nobody"]}]})
    assert names["of_nobody_on_record"] == ["Nobody Ltd"]
    priced = stored(deployment, people["analyst"], set_key="priced", affected_source="CUSTOMER_PROVIDED")
    ran = simulation_service.simulate_scenario(priced, seed=7, draws=10_000)
    assert validity_service.issue_card(ran.result).card is not None
    approve_for_receipt(priced)

    found = page()
    items = found["concerns"]
    assert [one["on"] for one in items] == sorted((one["on"] for one in items), reverse=True)
    by = {}
    for one in items:
        by.setdefault(one["what"], []).append(one)
        assert one["why"] and one["do"] and one["source"]["reads_as"].startswith("the source's own words")
    assert not {"score", "severity", "urgent", "priority"} & set(json.dumps(found).replace('"', " ").split())
    payroll, bank = by["incident"]
    assert payroll["title"].startswith("Example Payroll GmbH") and "another name you stated" in payroll["why"][0]
    assert payroll["do"].startswith("Ask Example Payroll ")
    touched = next(one for one in payroll["scenarios"] if one["scenario"] == str(priced.uuid))
    assert touched["figure_today"]["known"] and touched["figure_today"]["bad_year"]
    assert bank["why"] == ["it hit banking, the industry recorded for you", "it happened in DE, a country recorded for you"]
    assert [one["why"] for one in by["insurance_change"]] == [['your policy "cyber" is entered as cyber']]
    assert by["outage"][0]["why"] == ["your records name example ai as a provider"] and len(by["duty"]) == 1
    assert {"CVE-2026-10001", "CVE-2026-10003"} <= {one["title"].split(":")[0] for one in by.get("exploited_hole", [])} or (
        found["older_with_a_link"] or found["more_with_a_link"])
    # The name that looks alike, the parcel company and the policy for crime.
    assert found["without_a_link"]["by_kind"]["incident"] == 2 and found["without_a_link"]["by_kind"]["insurance_change"] == 1

    other = Deployment.objects.create(name="another customer", owner=people["other"])
    assert page(of=other)["concerns"] == []
    assert _client(people["other"]).get(f"{root}concerns/").status_code == 403
