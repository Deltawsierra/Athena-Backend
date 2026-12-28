"""An engagement's answer says whether its window is open and whether it covers a host, by
the same functions a launch asks, so nobody who reads it has to guess either."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from tests.test_a_lost_launch_answer_reads_unknown import _analyst, _client, _engagement

pytestmark = pytest.mark.django_db


def _read(engagement, **params):
    answer = _client(engagement.created_by).get(f"/api/pentest/engagements/{engagement.pk}/", params)
    assert answer.status_code == 200
    return answer.json()


@pytest.mark.parametrize(
    ("starts", "ends", "is_open"),
    [(-1, 1, True), (-2, -1, False), (1, 2, False), (None, 1, False), (-1, None, False)],
    ids=["inside", "over", "not begun", "no start", "no end"],
)
def test_it_says_whether_its_window_is_open_now(starts, ends, is_open):
    at = lambda hours: None if hours is None else timezone.now() + timedelta(hours=hours)  # noqa: E731
    engagement = _engagement(_analyst(), testing_window_start=at(starts), testing_window_end=at(ends))
    assert _read(engagement)["window_open"] is is_open is engagement.window_is_open()
    listed = _client(engagement.created_by).get("/api/pentest/engagements/").json()
    [row] = [row for row in (listed["results"] if isinstance(listed, dict) else listed) if row["id"] == engagement.pk]
    assert row["window_open"] is is_open


def test_the_window_is_not_a_caller_s_to_say():
    engagement = _engagement(_analyst(), testing_window_end=timezone.now() - timedelta(hours=1))
    client = _client(engagement.created_by)
    answer = client.patch(f"/api/pentest/engagements/{engagement.pk}/", {"window_open": True}, format="json")
    assert answer.status_code == 200 and answer.json()["window_open"] is False


@pytest.mark.parametrize("host", ["a.example", "api.a.example", "A.Example.", "b.example", "xa.example", "", "a.example/x"])
def test_it_says_whether_it_covers_a_host_as_a_launch_would(host):
    engagement = _engagement(_analyst(), scope_hosts=["a.example"], status="paused")
    assert _read(engagement, covers=host)["covers"] is engagement.covers(host)


def test_it_says_nothing_of_a_host_nobody_asked_about():
    assert "covers" not in _read(_engagement(_analyst()))
