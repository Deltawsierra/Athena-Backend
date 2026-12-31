"""A customer may live a day ahead of the server, or a day behind. What it reports of its day is taken, what it owes by a
day is not late before the day is over where it is, and a forecast cannot be made once its period began anywhere."""

from datetime import UTC, date, datetime
from unittest import mock

import pytest
from django.utils import timezone

from assurance import days
from assurance.economics.engine import stated
from assurance.economics.engine.stated import StatedRefused
from assurance.records import result_parts

#: Eight in the evening of December 31 in New York; two in the afternoon of January 1 in Kiritimati was at midnight UTC.
EVENING = datetime(2027, 1, 1, 1, 0, tzinfo=UTC)


def _at(moment):
    return mock.patch.object(timezone, "now", lambda: moment)


@pytest.mark.parametrize(("moment", "furthest", "latest"), [
    (datetime(2026, 12, 31, 9, 59, tzinfo=UTC), date(2026, 12, 31), date(2026, 12, 30)),
    (datetime(2026, 12, 31, 10, 0, tzinfo=UTC), date(2027, 1, 1), date(2026, 12, 30)),  # three days at one moment
    (datetime(2026, 12, 31, 12, 0, tzinfo=UTC), date(2027, 1, 1), date(2026, 12, 31)),
    (EVENING, date(2027, 1, 1), date(2026, 12, 31)),
    (datetime(2028, 2, 29, 11, 0, tzinfo=UTC), date(2028, 3, 1), date(2028, 2, 28)),
])
def test_the_newest_day_begun_and_the_oldest_not_over(moment, furthest, latest):
    assert (days.furthest(moment), days.latest(moment)) == (furthest, latest)
    with _at(moment):
        assert (days.furthest(), days.latest()) == (furthest, latest)


def test_who_does_a_retest_by_a_day_has_that_whole_day():
    row = mock.Mock(due_on=date(2026, 12, 31), owner_ref="user:1", owner_name="ann", version=1, why="")
    assert result_parts._owner(row, days.latest(EVENING))["late"] is False
    assert result_parts._owner(row, days.latest(datetime(2027, 1, 1, 12, 0, tzinfo=UTC)))["late"] is True


def _loss(happened_on):
    return {"kind": "notification", "what": "letters", "happened_on": happened_on, "state": "open"}


def test_a_loss_of_today_is_taken_from_where_today_has_begun_and_a_later_one_is_not():
    now = datetime(2026, 12, 31, 15, 0, tzinfo=UTC)
    today, begun = now.date(), days.furthest(now)

    def refused(body, *said):
        try:
            stated.loss(body, *said)
        except StatedRefused as refusal:
            return refusal.detail
        return None

    ahead = "happened_on is not in the future"
    assert refused(_loss("2027-01-01"), today) == ahead
    assert refused(_loss("2027-01-01"), today, begun) != ahead
    assert refused(_loss("2027-01-02"), today, begun) == ahead
