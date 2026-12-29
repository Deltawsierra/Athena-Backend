"""Silence is "not heard" only where a person had asked for the watcher and it was longer than asked.
Where nobody asked, where this service itself did not run, and where nobody read what arrived, the
answer has another word."""

from __future__ import annotations

from datetime import timedelta
from unittest import mock

import pytest
from django.utils import timezone

from assurance.models import Deployment, IdentityEvidence
from assurance.watching import heard, last_hours
from assurance.watching.models import HeardSpan, OwnSpan, WatchersExpected

pytestmark = pytest.mark.django_db
HOUR = timedelta(hours=1)


@pytest.fixture
def shop():
    return Deployment.objects.create(name="shop")


def _ask(shop, at, **every):
    WatchersExpected.objects.create(
        deployment=shop, said_at=at, said_by_ref="user:1", said_by_name="ada",
        watchers=[{"watcher": name, "every_minutes": n, "since": at.isoformat()} for name, n in every.items()])


def _own(what, a, b):
    OwnSpan.objects.create(what=what, heard_from=a, heard_until=b, slot=int(a.timestamp() // 300))


def _read(shop):
    said = last_hours.last_hours(Deployment.objects.filter(pk=shop.pk))
    return said, said["deployments"][0], {one["watcher"]: one for one in said["deployments"][0]["watchers"]}


def _words(pieces):
    return [piece["state"] for piece in pieces]


def test_the_same_silence_is_a_gap_only_from_when_it_was_asked_for(shop):
    now = timezone.now()
    heard.hear(shop.pk, "camera", now - 30 * HOUR, now - 10 * HOUR)
    _said, one, rows = _read(shop)
    assert _words(rows["camera"]["pieces"]) == ["heard", "not_expected"] and one["expected"] is None

    _ask(shop, now - 4 * HOUR, camera=60)
    heard.hear(shop.pk, "camera", now - HOUR)
    _said, one, rows = _read(shop)
    assert _words(rows["camera"]["pieces"]) == ["heard", "not_expected", "not_heard", "heard", "not_due"]
    gap = rows["camera"]["pieces"][2]
    assert (gap["from"], gap["until"]) == ((now - 4 * HOUR).isoformat(), (now - HOUR).isoformat())
    assert gap["service_ran"] == "not_known"  # nobody asked this service whether it ran
    assert _words(one["together"]) == _words(rows["camera"]["pieces"][:3]) + ["not_due"]


def test_saying_the_same_again_hides_no_silence(shop):
    from assurance.watching import expected

    by = mock.Mock(pk=1, get_username=lambda: "ada")
    asked = {"watchers": [{"watcher": "camera", "every_minutes": 60}]}
    with mock.patch.object(expected.timezone, "now", return_value=timezone.now() - 3 * HOUR):
        expected.say(shop, asked, by=by)
    expected.say(shop, asked, by=by)
    assert "not_heard" in _words(_read(shop)[2]["camera"]["pieces"])


def test_a_silence_while_this_service_did_not_answer_is_not_the_watchers(shop):
    now = timezone.now()
    _ask(shop, now - 48 * HOUR, camera=30)
    heard.hear(shop.pk, "camera", now - 30 * HOUR, now - 6 * HOUR)
    heard.hear(shop.pk, "camera", now - 4 * HOUR + timedelta(minutes=5), now)
    _own(OwnSpan.ANSWERED, now - 30 * HOUR, now - 6 * HOUR)
    _own(OwnSpan.SILENT, now - 6 * HOUR, now - 4 * HOUR)
    _own(OwnSpan.ANSWERED, now - 4 * HOUR, now)
    said, _one, rows = _read(shop)
    assert _words(rows["camera"]["pieces"]) == ["heard", "service_not_running", "not_due", "heard"]
    assert _words(said["service"]["pieces"]) == ["answered", "did_not_answer", "answered"]


def test_records_and_polls_are_read_by_the_command_and_not_known_without_it(shop):
    from pentest.models import PollingEngine

    now = timezone.now()
    _ask(shop, now - 48 * HOUR, **{"sign_in": 600, "engine:north": 5})
    assert {name: _words(row["pieces"]) for name, row in _read(shop)[2].items()} == {
        "sign_in": ["not_known"], "engine:north": ["not_known"]}

    for number, hours in enumerate((20, 13, 12.95, 5)):
        IdentityEvidence.objects.create(
            deployment=shop, kind="authentication", outcome_id=f"i{number}", observer_engine="collector", observer_key_id="k",
            evidence_digest="sha256:0", envelope={}, document={}, replay_key=f"p{number}", principal="p", witness="customer",
            observed_at=now, recorded_at=now - hours * HOUR)
    PollingEngine.objects.create(engine_id="north", first_polled_at=now - 48 * HOUR, last_polled_at=now)
    HeardSpan.objects.create(deployment=shop, watcher="old", heard_from=now - 1000 * HOUR, heard_until=now - 999 * HOUR, slot=1)
    with mock.patch.object(heard.outbound, "get", return_value=mock.Mock(status_code=200)):
        assert heard.note("http://service/api/health/") == {"spans": 3, "engines": 1, "deleted": 1, "answered": True}
        heard.note("http://service/api/health/")  # the same is read again, and nothing is written twice
    assert HeardSpan.objects.filter(watcher="sign_in").count() == 3
    rows = _read(shop)[2]
    assert _words(rows["sign_in"]["pieces"])[-2:] == ["heard", "not_due"]
    # An engine keeps its last poll alone, so before the command ran nobody knows.
    assert _words(rows["engine:north"]["pieces"])[:2] == ["not_known", "heard"]
