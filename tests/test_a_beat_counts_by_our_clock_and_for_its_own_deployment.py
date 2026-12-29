"""A watcher says that it runs. This service's clock says when, the caller writes for no deployment and
no kind it could not write for before, and two beats at once are one row."""

from __future__ import annotations

from datetime import timedelta
from unittest import mock

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Deployment
from assurance.watching import heard
from assurance.watching.models import HeardSpan, SpanRewriteRefused, WatchersExpected

pytestmark = pytest.mark.django_db


def _client(name, role):
    client = APIClient()
    user = get_user_model().objects.create_user(username=name, password="x", role=role)
    client.force_authenticate(user)
    return user, client


def _at(deployment, what="beats"):
    return f"/api/assurance/deployments/{deployment.uuid}/{what}/"


@pytest.fixture
def world():
    ada, first = _client("ada", "viewer")
    bob, second = _client("bob", "viewer")
    shop, bank = Deployment.objects.create(name="shop", owner=ada), Deployment.objects.create(name="bank", owner=bob)
    return shop, bank, first, second, _client("root", "admin")[1]


def test_a_time_that_is_sent_is_refused_and_ours_is_written(world):
    shop, _bank, _first, _second, admin = world
    forged = {"watcher": "camera", "heard_at": "2020-01-01T00:00:00Z"}
    assert admin.post(_at(shop), forged, format="json").status_code == 400
    assert not HeardSpan.objects.exists()
    before, state = timezone.now(), Deployment.objects.values_list("decision", "decision_revision").get(pk=shop.pk)
    assert admin.post(_at(shop), {"watcher": "camera"}, format="json").status_code == 200
    assert before <= HeardSpan.objects.get().heard_from <= timezone.now()
    assert Deployment.objects.values_list("decision", "decision_revision").get(pk=shop.pk) == state


def test_another_organization_reads_and_writes_nothing_of_it(world):
    shop, bank, first, second, admin = world
    asked = {"watchers": [{"watcher": "camera", "every_minutes": 60}]}
    assert admin.post(_at(shop, "expected-watchers"), asked, format="json").status_code == 201
    admin.post(_at(shop), {"watcher": "camera"}, format="json")
    for what in ("expected-watchers", "last-hours"):
        assert (first.get(_at(shop, what)).status_code, second.get(_at(shop, what)).status_code) == (200, 404)
    assert second.post(_at(shop), {"watcher": "camera"}, format="json").status_code == 404
    assert second.post(_at(shop, "expected-watchers"), asked, format="json").status_code == 404
    # Its own owner reads it, and may not change a deployment: that stays an administrator's.
    assert first.post(_at(shop), {"watcher": "camera"}, format="json").status_code == 403
    assert first.post(_at(shop, "expected-watchers"), asked, format="json").status_code == 403
    said = second.get("/api/assurance/deployments/last-hours/").json()
    assert [one["deployment"] for one in said["deployments"]] == [str(bank.uuid)] and said["count"] == 1
    assert "camera" not in str(said) and APIClient().post(_at(shop), {"watcher": "camera"}).status_code == 401
    assert HeardSpan.objects.count() == WatchersExpected.objects.count() == 1


def test_a_collector_speaks_for_its_own_kind_alone(world, monkeypatch):
    shop, _bank, _first, _second, admin = world
    monkeypatch.setenv("ASSURANCE_AUTHENTICATION_EVIDENCE_TOKEN", "t" * 40)
    monkeypatch.setenv("ASSURANCE_AUTHENTICATION_EVIDENCE_USER", "ada")
    collector = {"HTTP_X_AUTHENTICATION_EVIDENCE_TOKEN": "t" * 40}
    answers = [
        APIClient().post(_at(shop), {"watcher": name}, format="json", **collector).status_code
        for name in ("sign_in", "right_given", "camera")
    ]
    assert answers == [200, 403, 403]
    assert admin.post(_at(shop), {"watcher": "sign_in"}, format="json").status_code == 400
    assert list(HeardSpan.objects.values_list("watcher", flat=True)) == ["sign_in"]


def test_two_beats_at_once_are_one_row_that_only_moves_forward(world):
    shop = world[0]
    now = timezone.now().replace(minute=2, second=0, microsecond=0)
    insert = type(HeardSpan.objects.all()).bulk_create

    def a_moment_later(rows, objs, **options):
        """Another beat is written after this one looked, and before it writes."""
        HeardSpan(deployment=shop, watcher="camera", heard_from=now, heard_until=now, slot=objs[0].slot).save()
        return insert(rows, objs, **options)

    with mock.patch.object(type(HeardSpan.objects.all()), "bulk_create", a_moment_later):
        heard.hear(shop.pk, "camera", now + timedelta(seconds=40))
    for minute in range(1, 120):
        heard.hear(shop.pk, "camera", now + timedelta(minutes=minute))
    heard.hear(shop.pk, "camera", now + timedelta(minutes=3))
    row = HeardSpan.objects.get()
    assert (row.heard_from, row.heard_until) == (now, now + timedelta(minutes=119))
    with pytest.raises(SpanRewriteRefused):
        HeardSpan.objects.update(heard_until=now)


def test_names_are_capped(world, monkeypatch):
    shop, _bank, _first, _second, admin = world
    monkeypatch.setattr(heard, "WATCHERS_AT_MOST", 1)
    names = ("one", "two", "one")
    assert [admin.post(_at(shop), {"watcher": n}, format="json").status_code for n in names] == [200, 409, 200]
