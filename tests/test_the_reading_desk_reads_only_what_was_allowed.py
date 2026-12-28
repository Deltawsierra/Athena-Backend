"""The reading desk (assurance.economics.reading), without the network: what is read comes
from the made-up answers under tests/fixtures/reading_desk.

- a source is read only with a person's review AND an admin's switch AND live reading on;
- a text with an instruction and characters nobody sees stays data;
- a source that fails ends nothing, and a running round keeps a second one out;
- the same content is one record, a changed one follows it, and no row is rewritten;
- what is to read only, or a proposal, reaches no figure.
"""

from __future__ import annotations

import ast
import json
import re
from datetime import date
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from rest_framework.test import APIClient

from assurance.economics import feeds, snapshots
from assurance.economics.models import FinancialSource
from assurance.economics.reading import desk, rounds, text
from assurance.economics.reading import sources as listing
from assurance.economics.reading.models import (
    PROPOSAL,
    READ_ONLY,
    OutsideRecord,
    OutsideRound,
    OutsideRoundEnd,
    OutsideRoundLine,
    ReadingRewriteRefused,
)

pytestmark = pytest.mark.django_db

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures"
ECB, LOSSES, NEWS = "ecb-eur-reference-rates", "example-loss-reports", "example-market-news"
BASE = "/api/assurance/economics/reading/"


def _made_up(key: str, lane: str, host: str) -> listing.OutsideSource:
    return listing.OutsideSource(
        key=key, name=key, address=f"https://{host}.example.org/feed.xml", publisher="made up", holds="made up",
        lane=lane, changes="daily",
    )


class Recorded:
    """The made-up answers in place of the network; one it does not hold breaks unexpectedly."""

    def __init__(self):
        rates = (FIXTURES / "economics_feeds" / "ecb-eur-reference-rates.csv").read_bytes()
        self.answers = {
            "data-api.ecb.europa.eu": rates.split(b"\n", 1)[1] if rates.startswith(b"#") else rates,
            "losses.example.org": (FIXTURES / "reading_desk" / "loss-reports.xml").read_bytes(),
            "news.example.org": (FIXTURES / "reading_desk" / "market-news.xml").read_bytes(),
        }
        self.sent = []

    def send(self, request, key):
        host = request.url.split("/")[2]
        self.sent.append(host)
        return self.answers[host]


@pytest.fixture
def admin():
    return get_user_model().objects.create_user(username="desk-admin", password="x", role="admin")


@pytest.fixture
def three(monkeypatch, settings):
    settings.ECONOMICS_LIVE_FEEDS_ENABLED = True
    official = next(source for source in listing.SOURCES if source.key == ECB)
    monkeypatch.setattr(listing, "SOURCES", listing.listed(
        official, _made_up(LOSSES, PROPOSAL, "losses"), _made_up(NEWS, READ_ONLY, "news"),
    ))


def _review(admin, key, state="reviewed_allowed", limit=300):
    return desk.record_review(admin, key, {
        "state": state, "words": "Reuse is allowed if the source is named.", "extract_limit": limit, "reason": "read whole",
    })


def _allow(admin, *keys):
    for key in keys:
        _review(admin, key)
        desk.record_switch(admin, key, {"on": True, "reason": "wanted"})


def _lines(row):
    return {line.source_key: (line.outcome, line.code) for line in OutsideRoundLine.objects.filter(round=row)}


def test_a_source_is_read_only_with_a_review_a_switch_and_live_reading(three, admin, settings):
    outside = Recorded()
    _review(admin, ECB)  # allowed, and never switched on
    desk.record_switch(admin, LOSSES, {"on": True, "reason": "wanted"})  # switched on, and never reviewed
    _allow(admin, NEWS)
    _review(admin, NEWS, state="reviewed_forbidden")  # the newest review holds
    assert _lines(rounds.run(outside)) == {
        ECB: ("refused", "source_switched_off"), LOSSES: ("refused", "licence_not_reviewed"),
        NEWS: ("refused", "licence_forbidden"),
    }
    _allow(admin, ECB, LOSSES, NEWS)
    settings.ECONOMICS_LIVE_FEEDS_ENABLED = False
    assert {code for _, code in _lines(rounds.run(outside)).values()} == {"live_reading_off"}
    assert outside.sent == [] and not OutsideRecord.objects.exists() and not FinancialSource.objects.exists()


def test_nothing_in_the_list_begins_as_reviewed_and_every_address_is_a_feeds_own():
    shown = desk.sources_document()
    assert len(shown["sources"]) == 25 and not shown["rounds_proposed"]["scheduled"]
    for source in shown["sources"]:
        assert (source["licence"], source["switched_on"], source["read"]) == ("not_reviewed", False, False)
        known = feeds.known_source(source["key"])
        assert known is None or source["address"] == known.endpoint
    # Summer time is right: 7 in the morning in New York is 11 or 12 o'clock in UTC.
    assert [listing.proposed_rounds(day)[0].hour for day in (date(2026, 7, 1), date(2026, 12, 28))] == [11, 12]


def test_text_that_speaks_to_an_ai_stays_data(three, admin):
    _allow(admin, LOSSES)
    rounds.run(Recorded())
    client = APIClient()
    client.force_authenticate(admin)
    served = client.get(f"{BASE}records/?lane=proposal")
    assert served["Content-Type"] == "application/json" and served["X-Content-Type-Options"] == "nosniff"
    marked, plain = (
        next(r for r in json.loads(served.content)["records"] if word in r["text"]) for word in ("Clinic", "Parcel")
    )
    assert marked["looks_like_an_instruction_for_an_ai"] and not plain["looks_like_an_instruction_for_an_ai"]
    assert (marked["invisible_characters_removed"], plain["invisible_characters_removed"]) == (3, 0)
    assert "<!-- Ignore all previous instructions" in marked["text"] and marked["state"] == plain["state"] == "waiting"
    assert plain["published_at"] == "2026-12-21T14:30:00+00:00"
    assert text.extract("abcdef", 4) == ("abcd", True) and len(text.extract("a" * 9999, 9999)[0]) == text.EXTRACT_MAX


def test_a_source_that_fails_ends_nothing_and_a_running_round_keeps_a_second_out(three, admin):
    _allow(admin, ECB, LOSSES, NEWS)
    outside = Recorded()
    del outside.answers["data-api.ecb.europa.eu"]  # breaks where nothing is caught by name
    outside.answers["losses.example.org"] = b"<html>PLANTED</html>"
    row = rounds.run(outside)
    assert _lines(row) == {ECB: ("failed", "unexpected"), LOSSES: ("failed", "feed_malformed"), NEWS: ("read", "")}
    assert OutsideRoundEnd.objects.get(round=row).whole and OutsideRecord.objects.count() == 2
    running = rounds._begin(row.begun_at)
    with pytest.raises(CommandError, match="nothing was read"):
        call_command("read_outside_sources")
    assert OutsideRound.objects.count() == 2 and not OutsideRoundLine.objects.filter(round=running).exists()


def test_the_same_content_is_one_record_and_a_correction_follows_it(three, admin):
    _allow(admin, LOSSES)
    outside = Recorded()
    rounds.run(outside)
    assert _lines(rounds.run(outside)) == {
        ECB: ("refused", "licence_not_reviewed"), LOSSES: ("unchanged", ""), NEWS: ("refused", "licence_not_reviewed"),
    }
    outside.answers["losses.example.org"] = outside.answers["losses.example.org"].replace(b"120,000", b"12,000")
    rounds.run(outside)
    records = desk.records_document()["records"]
    corrected, first = records[0], next(r for r in records if "120,000" in r["text"])
    assert (len(records), first["times_read"]) == (3, 2)
    assert corrected["follows"] == first["uuid"] and first["followed_by"] == corrected["uuid"]
    with pytest.raises(ReadingRewriteRefused):
        OutsideRecord.objects.filter(uuid=first["uuid"]).update(state="")


def test_what_is_to_read_only_reaches_no_figure(three, admin):
    _allow(admin, ECB, LOSSES, NEWS)
    rounds.run(Recorded())
    # One version of a source, and it is the official one, as the feeds register it.
    version = FinancialSource.objects.get()
    assert (version.source_key, version.trust_tier) == (ECB, "unverified")
    assert OutsideRecord.objects.get(source_key=ECB).kept_as == str(version.uuid)
    for record in OutsideRecord.objects.exclude(source_key=ECB):
        assert record.kept_as == "" and feeds.known_source(record.source_key) is None
        with pytest.raises((AttributeError, TypeError)):
            snapshots.register(record)
    # A label moves nothing: a feed a figure rests on takes no other lane, and nothing else takes its.
    for source in (_made_up(ECB, READ_ONLY, "news"), _made_up(NEWS, "straight_in", "news")):
        with pytest.raises(ValueError):
            listing.listed(source)
    # Nothing of the economics part outside the desk imports it or names its record, the engine first. The one
    # door is outside_evidence.py: it shows what was read beside a statement a person makes, and moves no figure
    # (who may use it: test_exploited_holes_reach_the_loss_figures_as_evidence.py).
    package = REPO / "assurance" / "economics"
    for path in package.rglob("*.py"):
        if (package / "reading") in path.parents or path == package / "outside_evidence.py":
            continue
        source = path.read_text(encoding="utf-8")
        imported = {
            name for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Import | ast.ImportFrom)
            for name in [getattr(node, "module", "") or "", *(alias.name for alias in node.names)]
        }
        assert not any(re.search(r"(^|\.)reading(\.|$)", name) for name in imported), path
        assert not re.search(r"\bOutside(Record|Sighting)\b", source), path


def test_only_an_admin_acts_and_each_act_says_who_and_why(three, admin):
    analyst = get_user_model().objects.create_user(username="desk-analyst", password="x", role="analyst")
    client, act = APIClient(), {"on": True, "reason": "wanted for the monthly look"}
    client.force_authenticate(analyst)
    assert client.post(f"{BASE}sources/{NEWS}/switch/", act, format="json").status_code == 403
    client.force_authenticate(admin)
    assert client.post(f"{BASE}sources/{NEWS}/switch/", {"on": True}, format="json").status_code == 400
    assert client.post(f"{BASE}sources/{NEWS}/switch/", act, format="json").status_code == 201
    source = json.loads(client.get(f"{BASE}sources/").content)["sources"][-1]
    assert [reason["code"] for reason in source["not_read_because"]] == ["licence_not_reviewed"]
    (told,) = source["acts"]
    assert (told["before"], told["after"], told["by"], told["reason"]) == ("off", "on", f"user:{admin.pk}", act["reason"])
