"""Providers' public status histories, read from made-up answers without the network: what one
outage is, how often a year and how long, and the statement that is offered and never made."""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal

import pytest

from assurance.economics.engine import occurrence as oc
from assurance.economics.models import ScenarioOccurrence
from assurance.economics.reading import outages
from assurance.economics.reading import sources as listing
from assurance.economics.reading.models import READ_ONLY
from assurance.models import Asset, Provider
from tests.test_economics_report import _client
from tests.test_economics_simulation_service import (  # noqa: F401 - fixtures
    deployment,
    people,
)
from tests.test_exploited_holes_reach_the_loss_figures_as_evidence import (  # noqa: F401 - a fixture
    FIXTURES,
    admin,
    read_once,
)

pytestmark = pytest.mark.django_db


def test_entries_that_overlap_are_one_outage_and_a_gap_ends_a_history():
    entries = outages.read(outages.GOOGLE, (FIXTURES / "google_cloud.json").read_bytes())["entries"]
    assert [(one["service"], one["ended"] is None, one["open"]) for one in entries] == [
        ("Example Storage", False, False), ("Example Models", False, False), ("Example Models", True, False)], (
        "an end before the beginning is no length")
    assert len(outages.outages(entries)) == 3 and len(outages.outages(entries, together=True)) == 2
    newest, older = datetime(2026, 6, 1, tzinfo=UTC), datetime(2026, 1, 1, tzinfo=UTC)
    since, until, _held = outages.joined([(newest, entries[:2]), (older, entries[2:])])
    assert (since.date(), until) == (date(2026, 5, 2), newest), "answers that do not touch are not joined"


def test_a_declared_provider_s_history_is_offered_as_evidence_and_never_stated(
    monkeypatch, settings, admin, people, deployment  # noqa: F811
):
    source = listing.OutsideSource(
        key="example-status", name="Example AI", address="https://status.example.org/api/v2/incidents.json",
        publisher="Example AI", holds="made up", lane=READ_ONLY, changes="daily", form=outages.STATUSPAGE,
        providers=("Example AI",))
    read_once(monkeypatch, settings, admin, source, (FIXTURES / "statuspage.json").read_bytes())
    client, address = _client(people["analyst"]), f"/api/assurance/deployments/{deployment.uuid}/economics/provider-outages/"
    assert client.get(address).json()["state"] == "not_known", "no asset declares a provider"

    provider = Provider.objects.create(name="example ai", kind=Provider.Kind.MODEL_PROVIDER)
    Asset.objects.create(deployment=deployment, name="model", kind=Asset.Kind.MODEL, provider=provider)
    answer = client.get(address, {"event": "ev-outage"}).json()
    [one] = answer["providers"]
    assert "own word" in answer["own_word"] and one["state"] == "read"
    assert [(out["hours"], out["still_open"], out["providers_own_words"]) for out in one["outages"]] == [
        (None, True, ["major"]), ("4", False, ["critical", "minor"]), ("0.5", False, ["minor"])], (
        "the oldest entry marks the beginning, and one the provider calls none is no outage")
    assert one["how_long_hours"]["as_they_were"] == ["0.5", "4"] and one["how_long_hours"]["without_a_known_end"] == 1
    rate = one["a_year"]
    assert rate["outages"] == 3 and Decimal(rate["low"]) < Decimal(rate["base"]) < Decimal(rate["high"])
    assert oc.parse({"events": one["offered"]["events"]}).document["events"][0]["event_key"] == "ev-outage"
    assert not ScenarioOccurrence.objects.exists()

    short = client.get(address, {"from": "2026-12-20"}).json()["providers"][0]
    assert short["state"] in ("refused", "read") and (short["state"] == "read") == (short["window"]["days"] >= 90)
